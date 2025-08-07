# Log2PSTree

> **Log2PSTree** is made to **build process trees** from log sources like Windows **Security.evtx (Event ID 4688)** or **Sysmon (Event ID 1)**, and from **forensic collections** such as live process exports in **CSV** — or **any other data source** that provides **PPID and PID**.

---

## Table of Contents

- [Installation](#installation)
- [Input supported](#input-supported)
- [CLI Reference](#cli-reference)
- [Output Files & Schemas](#output-files--schemas)
- [Processing Logic](#processing-logic)
- [Handling Huge Files](#handling-huge-files)
- [Examples](#examples)


## Installation

```bash
git clone https://github.com/maxspl/log2pstree.git
cd log2pstree
```
---

## Input supported

### JSONL - example : output of [evtx_dump](https://github.com/omerbenamram/evtx)
Each line is a JSON object. Use dotted paths to select fields:

- `--pid-path` (default: `Event.EventData.NewProcessId`)
- `--ppid-path` (default: `Event.EventData.ProcessId`)
- `--exe-path` (default: `Event.EventData.NewProcessName`)
- `--cmdline-path` (optional)
- `--time-path` (default: `Event.System.TimeCreated.#attributes.SystemTime`)

For **Windows Security.evtx (4688)** exported to JSONL, or **Sysmon (1)** JSONL exports, the defaults usually work.

### CSV
The header row must contain the names you pass in the `--*-path` options.
For CSV inputs, these options are treated as **column names**.

> Any source with **PPID** and **PID** works: Security.evtx (4688), Sysmon (1), EDR exports, or **live process lists** you dump to CSV during forensics.

> A detailed example is available below
---

## CLI Reference

```bash
python process_tree_builder.py --input INPUT \
  --output-dir OUTDIR \
  [--pid-path P] [--ppid-path P] [--cmdline-path P] [--exe-path P] [--time-path P] \
  [--event-id-path P] [--event-id-value V] \
  [--cmdline-truncate N] [--trees-cmdline-truncate N] [--trees-ascii] [--basename] \
  [--chunk-size N] [--temp-dir DIR] [--assume-sorted] [--input-format {auto,jsonl,csv}] \
  [--max-depth N] [--log-level {DEBUG,INFO,WARNING,ERROR}]
```

**Key options**

- `--output-dir` – Directory where results are written. Filenames are fixed:
  - `process_tree_output.jsonl`, `nodes.jsonl`, `trees.txt`
- `--chunk-size` – Records per in-RAM chunk before spilling to disk (default `200000`).
- `--temp-dir` – Directory for temporary chunk files (use a fast SSD).
- `--assume-sorted` – Skip external sort if the input is already ordered by time.
- `--input-format` – Force when the file extension is misleading (`jsonl` or `csv`).

**Formatting helpers**

- `--basename` – Show only the basename for executables in outputs.
- `--trees-ascii` – Use ASCII connectors instead of Unicode.
- `--cmdline-truncate` / `--trees-cmdline-truncate` – Truncate command lines in JSON/TXT.

---

## Output Files & Schemas

### `nodes.jsonl` (one line per **node**) -> this output allows to rebuild trees in SIEM (example using Splunk below)
```json
{
  "time": "2024-11-29T12:34:57.000000+00:00",
  "node_key": 5,
  "parent_key": 2,             // null for roots
  "pid": 5678,
  "ppid": 1234,
  "exe": "C:\\Windows\\System32\\whoami.exe",
  "cmdline": "whoami /all",
  "tree_id": 0,
  "depth": 1,
  "ancestor_pids_path": "1234",
  "path": "1234->5678"
}
```

### `process_tree_output.jsonl` (one line per **root** tree)
```json
{
  "tree_id": 0,
  "root_pid": 1234,
  "root_time": "2024-11-29T12:34:56.123456+00:00",
  "root_exe": "C:\\Windows\\System32\\cmd.exe"
}
```

### `trees.txt` (human-readable)
```
=== Tree 0 | root_pid=1234 | root_time=2024-11-29 12:34:56+00:00 | root_exe=cmd.exe ===
1234 cmd.exe [2024-11-29 12:34:56+00:00]
├── 5678 whoami.exe [2024-11-29 12:34:57+00:00] — whoami /all
└── 6790 powershell.exe [2024-11-29 12:35:02+00:00] — powershell -NoP -W Hidden ...
```

---

## Processing Logic

### 1) Parse & Normalize (Streaming)
- Read one record at a time (JSONL line or CSV row).
- Extract fields via dotted paths / column names.
- Normalize **PID/PPID** (decimal or hex like `0x4d2` → `1234`).
- Parse **time** to UTC from ISO‑8601, Unix seconds/ms, or DMTF/WMI.
- Optionally filter by `--event-id-value`.

### 2) Time Ordering
- If the input is **not** guaranteed sorted:
  1. Accumulate up to `--chunk-size` events in memory.
  2. Sort the chunk by `(time, seq)` and spill to a temp file.
  3. After all chunks, perform a **k‑way heap merge** to stream events in order.
- If `--assume-sorted`, skip the above and stream directly.

### 3) Streaming Tree Build
- Maintain a small in‑memory map: 
```python
pid_meta = { 
    pid: {
        "node_key",   # primary key inside nodes.jsonl
        "tree_id",    # which tree this PID belongs to
        "depth",      # 0 = root, 1 = 1st child, …
        "path",       # "400→500→510" – path from first parent to curent process
    }
}
```
- For each event in chronological order:
  - If `ppid` exists in the map → attach as a child in the same `tree_id`.
  - Else → start a new root, assign a fresh `tree_id` and record it in `process_tree_output.jsonl`.
- Emit each node immediately to `nodes.jsonl` (no batch buffering).

### 4) Pretty Trees
- Stream `nodes.jsonl`, externally sort by `(tree_id, node_key)` using the same chunk/merge approach.
- Assemble each tree and write the pretty output to `trees.txt`.

---

## Handling Huge Files

- **Lower `--chunk-size`** to reduce RAM; **increase** to speed up.
- Change **`--temp-dir`** to select a larger disk if needed
- Use **`--assume-sorted`** if your input is already ordered by time.
- Post‑process `nodes.jsonl` and `process_tree_output.jsonl` **line‑by‑line**.

---

## Examples

### Example 1: Process security.evtx (with 4688 and command lines logging enabled)

1) Convert evtx to json using [evtx_dump](https://github.com/omerbenamram/evtx)

```bash
./evtx_dump -f security.jsonl -o jsonl security.evtx 
```

2) Find the necessary keys in the json. We need these fields:
- process ID (**--pid-path**) 
- parent process ID (**--ppid-path**) 
- command line (**--cmdline-path**) 
- creation date of the process (**--time-path**) 
- name OR the path of the process (**--exe-path**) 
- event ID field (**--event-id-path**) 
- event ID to filter (**--event-id-value**) 

```json
{
    "Event": {
        "EventData": {
            "CommandLine": "\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1",
            "NewProcessId": "0xabc",
            "NewProcessName": "C:\\Windows\\System32\\conhost.exe",
            "ProcessId": "0x11e4",
        },
        "System": {
            "EventID": 4688,
        },
        "TimeCreated": {
            "#attributes": {
                "SystemTime": "2021-04-21T14:58:03.023771Z"
            }
        }
    }
}
```
Finally, we get the needed fields:
- process ID (**--pid-path**) -> Event.EventData.NewProcessId 
- parent process ID (**--ppid-path**) -> Event.EventData.ProcessId
- command line (**--cmdline-path**) -> Event.EventData.CommandLine
- creation date of the process (**--time-path**) -> Event.System.TimeCreated.#attributes.SystemTime
- name OR the path of the process (**--exe-path**) -> Event.EventData.NewProcessName
- event ID field (**--event-id-path**) -> Event.System.EventID 
- event ID to filter (**--event-id-value**) -> 4688

3) Launch the tool
```bash
python log2pstree.py \
  --input "security.jsonl" \
  --pid-path "Event.EventData.NewProcessId" \
  --ppid-path "Event.EventData.ProcessId" \
  --exe-path "Event.EventData.NewProcessName" \
  --cmdline-path "Event.EventData.CommandLine" \
  --time-path "Event.System.TimeCreated.#attributes.SystemTime" \
  --event-id-path "Event.System.EventID" \
  --event-id-value "4688" \
  --output-dir "output/"

2025-08-07 20:35:27,039 [INFO] Performing external chunked sort to guarantee chronological order...
2025-08-07 20:35:27,039 [INFO] Reading JSONL from ../log2pstree/security.jsonl
2025-08-07 20:35:27,040 [INFO] Parsed 58 events (from 59 rows)
2025-08-07 20:35:27,041 [INFO] Created 1 sorted chunk file(s); merging...
2025-08-07 20:35:27,041 [INFO] Streaming descendant tree build (bounded memory)
2025-08-07 20:35:27,041 [INFO] Writing outputs to directory: /opt/perso/pstree/output
  - Trees JSONL: output/process_tree_output.jsonl
  - Nodes JSONL: output/nodes.jsonl
2025-08-07 20:35:27,043 [INFO] Writing pretty trees to output/trees.txt
2025-08-07 20:35:27,044 [INFO] Done writing pretty trees.
```

4) Inspect the ouput
```bash
$ cat output/trees.txt 
=== Tree 0 | root_pid=5392 | root_time=2021-04-21 14:56:43.246337+00:00 | root_exe=C:\Windows\System32\cmd.exe ===
5392 C:\Windows\System32\cmd.exe [2021-04-21 14:56:43.246337+00:00] — C:\Windows\system32\cmd.exe /b /c start /b /min powershell.exe -nop -w hidden -noni -c "if([IntPtr]:…
└── 4416 C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe [2021-04-21 14:56:43.280332+00:00] — powershell.exe  -nop -w hidden -noni -c "if([IntPtr]::Size -eq 4){$b='powershell.exe'}else{$b=$env:w…
    ├── 2868 C:\Windows\System32\conhost.exe [2021-04-21 14:56:43.345871+00:00] — \??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
    └── 5048 C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe [2021-04-21 14:56:46.597935+00:00] — "C:\Windows\syswow64\WindowsPowerShell\v1.0\powershell.exe" -noni -nop -w hidden -c &([scriptblock]:…
[..]
```

5) Inspect the output in Splunk
- index output/nodes.jsonl in Splunk
- Find the tree of the process we are hunting, let's say we want to investigate **powershell**

![Alt text](/assets/find_tree.png)


- Once we have the tree ID of the powershell process (here its **0**) we are hunting, we can build its tree

```sql
index="evtx_sample" source="nodes.jsonl" tree_id=0	
| sort  _time
| eval indent=if(depth > 0, mvjoin(mvmap(mvrange(0, depth), "--"), ""), "")
| eval exe = indent . " " . exe
| table tree_id pid   exe cmdline
```

![Alt text](/assets/powershell_tree.png)

ℹ️ **Tip:**  If the tree is too large, we can adjust the query to exclude the childs of the parent processes.

For example, let’s say we target a process that has this path: **300->504->624->760->2788**.
We can first filter the PIDs in the path: **pid IN ("300", "504", "624", "760", "2788")** and finally the childs of the target processes:  **path="*->2788->*"**

```sql
index="evtx_sample" source="nodes.jsonl" tree_id=1880  (pid IN ("300", "504", "624", "760", "2788") OR path="*->2788->*")
| sort  time
| eval indent=if(depth > 0, mvjoin(mvmap(mvrange(0, depth), "--"), ""), "")
| eval exe = indent . " " . exe
| table tree_id pid   exe cmdline
```

### Example 2: parse processes .csv file collected from powershell commands

1) Collect PowerShell processes (same commands use by [DFIR ORC](https://github.com/DFIR-ORC/dfir-orc-config/blob/c2ccba4dd731b813cf782e2e4b65a5b14ffa6170/config/DFIR-ORC_config.xml#L437))
```powershell
powershell.exe Get-WMIObject win32_process | Export-Csv -NoTypeInformation -Encoding UTF8 -Path processes.csv
```

2) Find the necessary keys in the csv. We need these fields:
- process ID (**--pid-path**) -> ProcessId
- parent process ID (**--ppid-path**) -> ParentProcessId
- command line (**--cmdline-path**) -> CommandLine
- creation date of the process (**--time-path**) -> CreationDate
- name OR the path of the process (**--exe-path**) -> ProcessName

3) Launch the tool
```bash
python log2pstree.py \
  --input "processes.csv" \
  --pid-path "ProcessId" \
  --ppid-path "ParentProcessId" \
  --exe-path "ProcessName" \
  --cmdline-path "CommandLine" \
  --time-path "CreationDate" \
  --output-dir "output/"

2025-08-07 23:20:46,316 [INFO] Performing external chunked sort to guarantee chronological order...
2025-08-07 23:20:46,316 [INFO] Reading CSV from ../log2pstree/processes.csv
2025-08-07 23:20:46,323 [INFO] Parsed 274 events (from 274 rows)
2025-08-07 23:20:46,325 [INFO] Created 1 sorted chunk file(s); merging...
2025-08-07 23:20:46,325 [INFO] Streaming descendant tree build (bounded memory)
2025-08-07 23:20:46,325 [INFO] Writing outputs to directory: /opt/perso/pstree/output
  - Trees JSONL: output/process_tree_output.jsonl
  - Nodes JSONL: output/nodes.jsonl
2025-08-07 23:20:46,328 [INFO] Writing pretty trees to output/trees.txt
2025-08-07 23:20:46,332 [INFO] Done writing pretty trees.
```

4) Inspect the ouput
```bash
$ cat output/trees.txt 
1664 wininit.exe [2025-08-07 17:33:48.400074+00:00]
├── 1736 services.exe [2025-08-07 17:33:48.507883+00:00]
│   ├── 1956 svchost.exe [2025-08-07 17:33:48.912397+00:00] — C:\Windows\system32\svchost.exe -k DcomLaunch -p
│   │   ├── 5500 WmiPrvSE.exe [2025-08-07 17:33:49.982844+00:00] — C:\Windows\system32\wbem\wmiprvse.exe
│   │   ├── 8484 dllhost.exe [2025-08-07 17:33:50.902653+00:00] — C:\Windows\system32\DllHost.exe /Processid:{3EB3C877-1F16-487C-9050-104DBCD66683}
│   │   ├── 9096 WmiPrvSE.exe [2025-08-07 17:33:51.289308+00:00] — C:\Windows\sysWOW64\wbem\wmiprvse.exe -Embedding
[...]
```
