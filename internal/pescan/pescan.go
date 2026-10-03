// Package pescan implements a static analyser for Windows PE files.
//
// It is the part of the suite that does not depend on any signature feed: it
// looks at structure, entropy, imports and layout to flag files that behave
// like packed executables, droppers or process-injection tooling. Everything
// here is heuristic, so findings carry a score and a list of reasons rather
// than a binary verdict; the engine decides what to do with them.
package pescan

import (
	"bytes"
	"debug/pe"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"avsuite/internal/fileio"
)

// Finding is one heuristic hit.
type Finding struct {
	Severity string `json:"severity"` // info | low | medium | high
	Rule     string `json:"rule"`
	Detail   string `json:"detail"`
}

// Section describes one PE section.
type Section struct {
	Name        string  `json:"name"`
	Entropy     float64 `json:"entropy"`
	RawSize     uint32  `json:"raw_size"`
	VirtualSize uint32  `json:"virtual_size"`
	Writable    bool    `json:"writable"`
	Executable  bool    `json:"executable"`
}

// Result is the outcome of analysing a single file.
type Result struct {
	IsPE        bool      `json:"is_pe"`
	Machine     string    `json:"machine,omitempty"`
	Bits        int       `json:"bits,omitempty"`
	Subsystem   string    `json:"subsystem,omitempty"`
	Packer      string    `json:"packer,omitempty"`
	Timestamp   string    `json:"timestamp,omitempty"`
	Sections    []Section `json:"sections,omitempty"`
	Imports     []string  `json:"imports,omitempty"`
	OverlaySize int64     `json:"overlay_size,omitempty"`
	Score       int       `json:"score"`
	Findings    []Finding `json:"findings,omitempty"`
}

// maxAnalyseBytes caps how much of a file we pull into memory for structural
// analysis. A PE header lives at the front and the overlay is only measured,
// so anything past this is not worth the RAM.
const maxAnalyseBytes = 96 << 20

var packerSections = map[string]string{
	".upx0": "UPX", ".upx1": "UPX", ".upx2": "UPX", ".upx!": "UPX",
	".aspack": "ASPack", ".adata": "ASPack",
	".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
	".petite": "Petite", ".pklstb": "PKLite",
	".themida": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
	".enigma1": "Enigma", ".enigma2": "Enigma",
	".mpress1": "MPRESS", ".mpress2": "MPRESS",
	".rlpack": "RLPack", ".spack": "Simple Pack", ".svkp": "SVKP",
	".taz": "PESpin", ".y0da": "Yoda", ".z0mbie": "Zombie",
	".fsg!": "FSG", ".pecompact2": "PECompact", ".pec": "PECompact",
	".pec1": "PECompact", ".pec2": "PECompact",
	".shrink1": "Shrinker", ".shrink2": "Shrinker", ".shrink3": "Shrinker",
	".boom": "Boom", ".ccg": "CCG", ".gentee": "Gentee", ".neolite": "NeoLite",
	".packed": "Packed", ".winlice": "WinLice",
}

// rawPackerMarkers are byte strings found in the body of packed binaries.
var rawPackerMarkers = []struct {
	needle string
	name   string
}{
	{"UPX!", "UPX"}, {"UPX0", "UPX"}, {"MPRESS1", "MPRESS"}, {"MPRESS2", "MPRESS"},
	{".themida", "Themida"}, {"Themida", "Themida"}, {"VMProtect", "VMProtect"},
	{"ASPack", "ASPack"}, {"PECompact2", "PECompact"}, {"NsPack", "NsPack"},
	{"PEC2", "PECompact"}, {"FSG!", "FSG"}, {"!This program cannot be run in DOS mode", ""},
}

// apiWeight maps an imported function to the weight it contributes and a
// human-readable reason. Only the highest weight per function is applied.
type apiWeight struct {
	weight int
	reason string
}

var suspiciousAPIs = map[string]apiWeight{
	// Cross-process memory manipulation: process injection.
	"virtualallocex":             {30, "allocates memory in another process"},
	"writeprocessmemory":         {35, "writes into another process's memory"},
	"readprocessmemory":          {15, "reads another process's memory"},
	"createremotethread":         {35, "starts a thread in another process"},
	"ntunmapviewofsection":       {35, "unmaps a process image (hollowing)"},
	"zwunmapviewofsection":       {35, "unmaps a process image (hollowing)"},
	"ntmapviewofsection":         {25, "maps a section into a process"},
	"queueuserapc":               {20, "queues an APC for injection"},
	"setthreadcontext":           {25, "rewrites a thread context (hollowing)"},
	"virtualprotect":             {15, "changes memory protection (shellcode)"},
	"virtualprotectex":           {20, "changes protection in another process"},
	"createtoolhelp32snapshot":   {15, "enumerates running processes"},
	"process32first":             {10, "enumerates running processes"},
	"process32next":              {10, "enumerates running processes"},
	"openprocess":                {15, "opens a handle to another process"},
	"adjusttokenprivileges":      {30, "escalates privileges"},
	"lookupprivilegevalue":       {15, "looks up a privilege to escalate"},
	"isdebuggerpresent":          {10, "checks for a debugger"},
	"checkremotedebuggerpresent": {10, "checks for a debugger"},
	"ntqueryinformationprocess":  {10, "queries process info (anti-debug)"},
	"outputdebugstring":          {5, "debug output"},
	"setwindowshookex":           {30, "installs a system-wide hook (keylogging)"},
	"getasynckeystate":           {25, "reads raw keystrokes (keylogging)"},
	"getkeystate":                {15, "reads keyboard state"},
	"getkeyboardstate":           {15, "reads keyboard state"},
	"getforegroundwindow":        {10, "tracks the active window"},
	// Crypto / ransomware shape.
	"cryptencrypt":        {25, "encrypts data (ransomware behaviour)"},
	"cryptgenkey":         {20, "generates a key (ransomware behaviour)"},
	"cryptacquirecontext": {15, "acquires a crypto context"},
	"bcryptencrypt":       {25, "encrypts data (ransomware behaviour)"},
	// Networking.
	"urldownloadtofile": {30, "downloads a file from the internet"},
	"internetopenurl":   {20, "fetches a URL"},
	"internetreadfile":  {20, "reads data from the internet"},
	"internetopen":      {15, "opens an internet session"},
	"winhttpopen":       {15, "opens an HTTP session"},
	"wsastartup":        {10, "initialises Winsock"},
	"wsasocket":         {10, "opens a network socket"},
	"connect":           {10, "connects to a remote host"},
	"send":              {5, "sends network data"},
	"recv":              {5, "receives network data"},
	// Persistence.
	"createservice":       {30, "installs a Windows service"},
	"openscmanager":       {20, "manipulates the service manager"},
	"changeserviceconfig": {25, "reconfigures a Windows service"},
	"regsetvalueex":       {15, "writes a registry value (persistence)"},
	"regcreatekeyex":      {10, "creates a registry key"},
	"regsetvalue":         {10, "writes a registry value"},
	// Execution and evasion.
	"winexec":                 {20, "launches a program"},
	"shellexecute":            {15, "launches a program or URL"},
	"shellexecuteex":          {15, "launches a program or URL"},
	"createprocess":           {5, "launches a program"},
	"createprocessasuser":     {10, "launches a program as another user"},
	"setfileattributes":       {10, "hides files by changing attributes"},
	"movefileex":              {10, "moves a file (often for self-deletion)"},
	"findfirstfile":           {5, "enumerates the filesystem"},
	"findnextfile":            {5, "enumerates the filesystem"},
	"getsysteminfo":           {5, "fingerprints the machine"},
	"globalmemorystatusex":    {5, "fingerprints the machine"},
	"getvolumeinformation":    {5, "fingerprints the machine"},
	"createmutex":             {5, "creates a mutex (sandbox evasion)"},
	"gettickcount":            {5, "times execution (sandbox evasion)"},
	"queryperformancecounter": {5, "times execution (sandbox evasion)"},
	"loadlibrary":             {5, "resolves a library at runtime"},
	"getprocaddress":          {10, "resolves an API at runtime"},
}

// AnalyseFile reads and analyses path. A non-PE file yields IsPE=false and no
// error; that is a normal outcome, not a failure.
//
// The MZ magic is sniffed before anything substantial is read, so the common
// case — a document, a picture, a database — costs two bytes instead of a
// full buffer.
func AnalyseFile(path string) (*Result, error) {
	f, err := fileio.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}

	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Empty or pathologically small file: nothing to analyse.
			return &Result{}, nil
		}
		return nil, err
	}
	if magic[0] != 'M' || magic[1] != 'Z' {
		return &Result{}, nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	size := st.Size()
	read := size
	if read > maxAnalyseBytes {
		read = maxAnalyseBytes
	}
	data := make([]byte, read)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	return AnalyseBytes(data, size)
}

// AnalyseBytes analyses an in-memory image. fileSize is the true size on disk,
// which may exceed len(data) when the file was truncated for analysis.
func AnalyseBytes(data []byte, fileSize int64) (*Result, error) {
	res := &Result{}
	if !looksLikePE(data) {
		return res, nil
	}
	res.IsPE = true

	pf, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		// A malformed header on something that claims to be a PE is itself
		// worth reporting: broken headers are common in packed malware.
		res.add("medium", "pe.malformed_header", fmt.Sprintf("PE header could not be parsed: %v", err))
		res.Score += 25
		return res, nil
	}
	defer pf.Close()

	res.Machine = machineName(pf.Machine)
	res.Subsystem, res.Bits = optionalHeaderInfo(pf)

	// Section table and entropy.
	var maxRawEnd uint32
	for _, s := range pf.Sections {
		sec := Section{
			Name:        strings.TrimRight(s.Name, "\x00"),
			RawSize:     s.Size,
			VirtualSize: s.VirtualSize,
			Writable:    s.Characteristics&pe.IMAGE_SCN_MEM_WRITE != 0,
			Executable:  s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0,
		}
		if d, err := s.Data(); err == nil {
			sec.Entropy = Entropy(d)
		}
		if end := s.Offset + s.Size; end > maxRawEnd {
			maxRawEnd = end
		}
		res.Sections = append(res.Sections, sec)

		if p, ok := packerSections[strings.ToLower(sec.Name)]; ok && res.Packer == "" {
			res.Packer = p
		}
		// A large, near-random section means the real code is compressed or
		// encrypted and only unpacked at runtime.
		if sec.RawSize >= 4096 && sec.Entropy >= 7.2 {
			res.add("medium", "pe.high_entropy_section",
				fmt.Sprintf("section %q has entropy %.2f over %d bytes", sec.Name, sec.Entropy, sec.RawSize))
			res.Score += 25
		}
		if sec.Writable && sec.Executable && sec.RawSize > 0 {
			res.add("medium", "pe.wx_section",
				fmt.Sprintf("section %q is both writable and executable", sec.Name))
			res.Score += 20
		}
		if sec.Name == "" {
			res.add("low", "pe.unnamed_section", "section with an empty name (common in packers)")
			res.Score += 10
		}
	}

	if res.Packer != "" {
		res.add("medium", "pe.packer_section",
			fmt.Sprintf("section table matches %s packer layout", res.Packer))
		res.Score += 35
	}

	// Raw marker scan for packers whose stubs leave strings behind.
	if res.Packer == "" {
		head := data
		if len(head) > 4<<20 {
			head = head[:4<<20]
		}
		for _, m := range rawPackerMarkers {
			if m.name == "" {
				continue
			}
			if bytes.Contains(head, []byte(m.needle)) {
				res.Packer = m.name
				res.add("medium", "pe.packer_marker",
					fmt.Sprintf("embedded %q marker indicates %s", m.needle, m.name))
				res.Score += 30
				break
			}
		}
	}

	// Imports.
	imports, err := pf.ImportedSymbols()
	if err == nil {
		res.Imports = dedupeSorted(imports)
		res.analyseImports()
	}
	if len(res.Imports) == 0 {
		res.add("medium", "pe.no_imports",
			"no import table: the binary resolves APIs dynamically or is packed")
		res.Score += 25
	}

	res.analyseTimestamp(pf)
	res.analyseTLS(pf)

	// Overlay: data appended past the last section. Installers use it
	// legitimately, but it is also how droppers carry a second payload.
	if fileSize > int64(maxRawEnd) && maxRawEnd > 0 {
		res.OverlaySize = fileSize - int64(maxRawEnd)
		if res.OverlaySize > 64<<10 {
			res.add("low", "pe.overlay",
				fmt.Sprintf("%d bytes appended after the last section", res.OverlaySize))
			res.Score += 10
		}
	}

	return res, nil
}

// normalizeAPI lowercases an import name and strips the ANSI/Unicode suffix.
// Binaries import LoadLibraryA and LoadLibraryW, never a bare LoadLibrary, so
// without this the table below would almost never match.
func normalizeAPI(name string) string {
	l := strings.ToLower(name)
	if len(l) > 1 {
		switch l[len(l)-1] {
		case 'a', 'w':
			if base := l[:len(l)-1]; suspiciousAPIs[base].weight > 0 {
				return base
			}
		}
	}
	return l
}

func (r *Result) analyseImports() {
	seen := map[string]bool{}
	// Import names arrive as "dll.dll:FunctionName".
	for _, imp := range r.Imports {
		name := imp
		if i := strings.LastIndex(imp, ":"); i >= 0 {
			name = imp[i+1:]
		}
		lname := normalizeAPI(name)
		w, ok := suspiciousAPIs[lname]
		if !ok || seen[lname] {
			continue
		}
		seen[lname] = true
		sev := "low"
		switch {
		case w.weight >= 30:
			sev = "high"
		case w.weight >= 15:
			sev = "medium"
		}
		r.add(sev, "pe.suspicious_import", fmt.Sprintf("%s: %s", name, w.reason))
		r.Score += w.weight
	}
	// Dynamic resolution plus memory writes is the classic loader pattern.
	if seen["loadlibrary"] && seen["getprocaddress"] && seen["virtualprotect"] {
		r.add("high", "pe.dynamic_loader",
			"combines runtime API resolution with memory protection changes")
		r.Score += 25
	}
}

func (r *Result) analyseTimestamp(pf *pe.File) {
	ts := pf.FileHeader.TimeDateStamp
	if ts == 0 {
		r.add("low", "pe.zero_timestamp", "compile timestamp is zero (stripped or forged)")
		r.Score += 10
		return
	}
	t := time.Unix(int64(ts), 0).UTC()
	r.Timestamp = t.Format(time.RFC3339)
	if t.After(time.Now().Add(24 * time.Hour)) {
		r.add("medium", "pe.future_timestamp",
			fmt.Sprintf("compile timestamp %s is in the future (forged)", r.Timestamp))
		r.Score += 20
	} else if t.Before(time.Unix(631152000, 0)) { // before 1990
		r.add("low", "pe.ancient_timestamp",
			fmt.Sprintf("compile timestamp %s predates Windows", r.Timestamp))
		r.Score += 10
	}
}

// analyseTLS flags a populated TLS directory. Legitimate TLS callbacks exist,
// but they also run before the entry point, which makes them a favourite
// anti-debug trick.
func (r *Result) analyseTLS(pf *pe.File) {
	var dirs []pe.DataDirectory
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:]
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:]
	default:
		return
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_TLS {
		if d := dirs[pe.IMAGE_DIRECTORY_ENTRY_TLS]; d.VirtualAddress != 0 && d.Size != 0 {
			r.add("low", "pe.tls_callbacks",
				"declares TLS callbacks that execute before the entry point")
			r.Score += 15
		}
	}
}

// Severity turns the accumulated score into a single label.
func (r *Result) Severity() string {
	switch {
	case r.Score >= 70:
		return "high"
	case r.Score >= 40:
		return "medium"
	case r.Score >= 20:
		return "low"
	case r.Score > 0:
		return "info"
	default:
		return ""
	}
}

func (r *Result) add(sev, rule, detail string) {
	r.Findings = append(r.Findings, Finding{Severity: sev, Rule: rule, Detail: detail})
}

// Entropy returns the Shannon entropy of b in bits per byte, 0..8.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}

func looksLikePE(data []byte) bool {
	return len(data) >= 64 && data[0] == 'M' && data[1] == 'Z'
}

func machineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x86-64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARM:
		return "arm"
	}
	return fmt.Sprintf("0x%04x", m)
}

func optionalHeaderInfo(pf *pe.File) (subsystem string, bits int) {
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return subsystemName(oh.Subsystem), 64
	case *pe.OptionalHeader32:
		return subsystemName(oh.Subsystem), 32
	}
	return "", 0
}

func subsystemName(s uint16) string {
	switch s {
	case pe.IMAGE_SUBSYSTEM_WINDOWS_GUI:
		return "gui"
	case pe.IMAGE_SUBSYSTEM_WINDOWS_CUI:
		return "console"
	case pe.IMAGE_SUBSYSTEM_NATIVE:
		return "native"
	}
	return fmt.Sprintf("%d", s)
}

func dedupeSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
