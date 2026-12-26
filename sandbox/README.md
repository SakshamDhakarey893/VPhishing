# VPhishing Sandbox Analysis

## 1. Investigation Information

- Sample Name: `safe_activity.py` (`~/Desktop/safe_activity.py`)
- Investigation Date: `2026-12-26` (VM time: `Dec 26 22:41`)
- Analyst: `lucifer` (VM session user; update with analyst full name if needed)
- Sample SHA-256: `649d8d392298b7fc17a53a5555a05948abed50cc197ef612421982181265b020`

## 2. Sandbox Environment

- Virtualization: `Oracle VirtualBox` (VM: `Kali-Attacker`, Snapshot: `Clean-Sandbox-State`)
- Operating System: `Kali Linux Desktop` (`lucifer@Lucifer`)
- Network: `Disabled` (`↑ 0.0 kB / ↓ 0.0 kB` observed in top bar)
- Shared Clipboard: `Disabled`
- Shared Folders: `Disabled`

## 3. Static Analysis

- File Name: `safe_activity.py`
- File Type: `Python 3 script (.py)`
- File Size: `602 bytes`
- SHA-256: `649d8d392298b7fc17a53a5555a05948abed50cc197ef612421982181265b020`
- VirusTotal Results: `Not queried (local synthetic sandbox test script; sandbox network disabled)`

## 4. Behavioural Analysis

- Processes Observed: `subprocess.run(["python3", "-c", "print('Child process started')"], check=True)` spawns a short-lived `python3` child process that exits immediately; `ps aux | grep python3` showed no persistent Python processes running (only `grep --color=auto python3`, PID `17344`).
- Files Created: `activity.txt` (`lab_dir / "activity.txt"`) containing `"This is a harmless sandbox testing exercise."`
- Files Modified: None observed beyond writing `activity.txt`.
- Network Activity: None (`↑ 0.0 kB / ↓ 0.0 kB`; no network modules or URLs in script).
- Registry Activity (Windows only): `N/A (Linux guest OS)`

## 5. Findings

- Suspicious Behaviour: None — benign local test script simulating file creation and child process execution.
- Evidence: Source inspection of `~/Desktop/safe_activity.py`, `ps aux` / `ps aux | grep python3` terminal output showing no lingering processes, and zero network throughput (`0.0 kB`).
- Analyst Observations: Sandbox baseline (`Clean-Sandbox-State`) and isolation controls behaved as expected. For complete archival documentation, capture `sha256sum` and file size before restoring the `Clean-Sandbox-State` snapshot.

## 6. Final Classification

- [x] Benign
- [ ] Suspicious
- [ ] Malicious
- [ ] Inconclusive

## 7. Conclusion

`safe_activity.py` was inspected in an isolated Oracle VirtualBox Kali Linux sandbox (`Kali-Attacker`, snapshot `Clean-Sandbox-State`) with networking disabled. Static code review and process monitoring (`ps aux | grep python3`) confirm it is a harmless testing exercise that writes `"This is a harmless sandbox testing exercise."` to `activity.txt`, runs a single non-persistent `python3 -c` print command, and generates no network activity or background persistence. Classification: **Benign**. Restore the `Clean-Sandbox-State` snapshot after recording the file's `sha256sum` and byte size.

