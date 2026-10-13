// Package procattr sets platform process attributes for helper programs.
//
// avsuite.exe is a GUI-subsystem program with no console. Any console
// program it starts (yara.exe, clamscan.exe, avscan.exe) gets a brand-new
// console window unless told otherwise, and real-time protection runs YARA
// once per changed file, so without this the desktop flashes terminal windows
// every time Temp or Downloads changes.
package procattr
