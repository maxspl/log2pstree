#!/usr/bin/env python3
import argparse
import csv
import json
import logging
import ntpath
import operator
import os
import re
import tempfile
import heapq
from functools import reduce
from datetime import datetime, timezone, timedelta

# Predefined output filenames (used with --output-dir)
DEFAULT_OUTPUT_FILENAME = "process_tree_output.jsonl"
DEFAULT_NODES_FILENAME = "nodes.jsonl"
DEFAULT_TREES_FILENAME = "trees.txt"


class ProcessTreeBuilder:
    def __init__(
        self,
        input_path,
        pid_path,
        ppid_path,
        max_depth=10,
        cmdline_path=None,
        cmdline_truncate=100,
        exe_path="Event.EventData.NewProcessName",
        time_path="Event.System.TimeCreated.#attributes.SystemTime",
        event_id_path="Event.System.EventID",
        event_id_value=None,  # optional; None => no filter
        output_dir=".",  # NEW: single option to control where outputs go
        basename=False,
        chunk_size=200000,
        temp_dir=None,
        assume_sorted=False,
        input_format="auto",  # "auto" | "jsonl" | "csv"
        trees_ascii=False,
        trees_cmdline_truncate=120,
    ):
        self.input_path = input_path
        self.pid_path = pid_path
        self.ppid_path = ppid_path
        self.cmdline_path = cmdline_path
        self.cmdline_truncate = cmdline_truncate
        self.exe_path = exe_path
        self.time_path = time_path
        self.event_id_path = event_id_path
        self.event_id_value = (
            str(event_id_value) if event_id_value not in (None, "") else None
        )

        self.max_depth = max_depth

        # NEW: ensure output directory exists and set predefined filenames
        self.output_dir = output_dir or "."
        os.makedirs(self.output_dir, exist_ok=True)
        self.output_path = os.path.join(self.output_dir, DEFAULT_OUTPUT_FILENAME)
        self.nodes_output_path = os.path.join(self.output_dir, DEFAULT_NODES_FILENAME)
        self.trees_output_path = os.path.join(self.output_dir, DEFAULT_TREES_FILENAME)

        self.basename = basename

        self.chunk_size = int(chunk_size)
        self.temp_dir = temp_dir
        self.assume_sorted = assume_sorted
        self.input_format = self._detect_input_format(input_format)

        self.trees_ascii = trees_ascii
        self.trees_cmdline_truncate = trees_cmdline_truncate

        self.logger = logging.getLogger(__name__)

        # DMTF (WMI) datetime regex, e.g. 20221128172936.200464+000
        self._dmtf_re = re.compile(
            r"^(?P<Y>\d{4})(?P<m>\d{2})(?P<d>\d{2})"
            r"(?P<H>\d{2})(?P<M>\d{2})(?P<S>\d{2})"
            r"(?:\.(?P<us>\d{1,6}))?"
            r"(?P<off>[+\-]\d{3})?$"
        )

    # ---------- helpers ----------
    def _detect_input_format(self, fmt):
        if fmt and fmt.lower() in ("jsonl", "csv"):
            return fmt.lower()
        lower = self.input_path.lower()
        if lower.endswith(".jsonl") or lower.endswith(".ndjson"):
            return "jsonl"
        if lower.endswith(".csv"):
            return "csv"
        return "jsonl"

    def _parse_path(self, path):
        if isinstance(path, (list, tuple)):
            return list(path)
        if not isinstance(path, str):
            return [path]
        parts = []
        for segment in path.split("."):
            if segment.isdigit():
                parts.append(int(segment))
            else:
                parts.append(segment)
        return parts

    def _get_from_path(self, data_obj, path):
        if data_obj is None:
            return None
        if isinstance(path, str) and isinstance(data_obj, dict) and path in data_obj:
            return data_obj[path]
        keys = self._parse_path(path)
        try:
            return reduce(operator.getitem, keys, data_obj)
        except Exception as e:
            self.logger.debug(f"Failed to extract path {keys}: {e}")
            return None

    def _norm_pid(self, value):
        if value is None:
            return None
        if isinstance(value, int):
            return value
        s = str(value).strip().lower()
        try:
            return int(s, 16) if s.startswith("0x") else int(s, 10)
        except ValueError:
            return None

    def _parse_time_dmtf(self, v: str):
        m = self._dmtf_re.match(v)
        if not m:
            return None
        Y = int(m.group("Y")); mo = int(m.group("m")); d = int(m.group("d"))
        H = int(m.group("H")); M = int(m.group("M")); S = int(m.group("S"))
        us_str = m.group("us") or "0"
        us = int(us_str.ljust(6, "0")[:6])
        off = m.group("off")
        tz = timezone.utc
        if off:
            sign = 1 if off[0] == "+" else -1
            minutes = int(off[1:])
            tz = timezone(sign * timedelta(minutes=minutes))
        try:
            return datetime(Y, mo, d, H, M, S, us, tzinfo=tz).astimezone(timezone.utc)
        except Exception:
            return None

    def _parse_time(self, value):
        if value is None:
            return None
        if isinstance(value, (int, float)):
            ts = value / 1000.0 if value > 1e12 else float(value)
            try:
                return datetime.fromtimestamp(ts, tz=timezone.utc)
            except Exception:
                return None
        if isinstance(value, str):
            v = value.strip()
            if not v:
                return None
            dt = self._parse_time_dmtf(v)
            if dt is not None:
                return dt
            try:
                num = float(v)
                ts = num / 1000.0 if num > 1e12 else num
                return datetime.fromtimestamp(ts, tz=timezone.utc)
            except Exception:
                pass
            if v.endswith("Z"):
                v = v[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(v)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                self.logger.debug(f"Unrecognized time format: {value!r}")
                return None
        return None

    def _stringify_event_id(self, raw):
        if raw is None:
            return None
        if isinstance(raw, dict):
            for k in ("#text", "value", "Value", "text"):
                if k in raw:
                    return str(raw[k])
        return str(raw)

    def _fmt_exe(self, exe):
        if exe is None:
            return ""
        if self.basename and isinstance(exe, str):
            return ntpath.basename(exe)
        return exe

    # ---------- parsing source -> normalized events ----------
    def _iter_rows_jsonl(self):
        with open(self.input_path, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                text = line.strip()
                if not text:
                    continue
                try:
                    yield line_num, json.loads(text)
                except Exception as e:
                    self.logger.warning(f"JSON parse error on line {line_num}: {e}")

    def _iter_rows_csv(self):
        with open(self.input_path, "r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for line_num, row in enumerate(reader, 2):  # header is line 1
                clean = {k: (v if v != "" else None) for k, v in row.items()}
                yield line_num, clean

    def _iter_source_rows(self):
        if self.input_format == "csv":
            self.logger.info(f"Reading CSV from {self.input_path}")
            return self._iter_rows_csv()
        else:
            self.logger.info(f"Reading JSONL from {self.input_path}")
            return self._iter_rows_jsonl()

    def _iter_parsed_events(self):
        total = 0
        kept = 0
        seq = 0

        for line_num, record in self._iter_source_rows():
            total += 1
            try:
                if self.event_id_value is not None:
                    if not self.event_id_path:
                        self.logger.warning(
                            "event-id-value provided but event-id-path is missing; skipping filter."
                        )
                    else:
                        raw_event_id = self._get_from_path(record, self.event_id_path)
                        event_id = self._stringify_event_id(raw_event_id)
                        if event_id != self.event_id_value:
                            continue

                pid = self._norm_pid(self._get_from_path(record, self.pid_path))
                ppid = self._norm_pid(self._get_from_path(record, self.ppid_path))
                if pid is None or ppid is None:
                    self.logger.debug(f"Skipping row {line_num}: pid/ppid invalid (pid={pid}, ppid={ppid})")
                    continue

                exe = self._get_from_path(record, self.exe_path)
                cmdline = self._get_from_path(record, self.cmdline_path) if self.cmdline_path else None
                if isinstance(cmdline, str) and self.cmdline_truncate and len(cmdline) > self.cmdline_truncate:
                    cmdline = cmdline[: self.cmdline_truncate] + "…"

                time_raw = self._get_from_path(record, self.time_path)
                dt = self._parse_time(time_raw)
                if dt is None:
                    self.logger.debug(f"Skipping row {line_num}: unparseable time {time_raw!r}")
                    continue

                yield {
                    "pid": pid,
                    "ppid": ppid,
                    "exe": exe,
                    "cmdline": cmdline,
                    "time": dt,
                    "time_epoch": dt.timestamp(),
                    "seq": seq,
                }
                kept += 1
                seq += 1

            except Exception as e:
                self.logger.warning(f"Error on line {line_num}: {e}")

        self.logger.info(f"Parsed {kept} events (from {total} rows)")

    # ---------- external sort (events) ----------
    def _write_chunk(self, chunk, temp_files):
        if not chunk:
            return
        chunk.sort(key=lambda r: (r["time_epoch"], r["seq"]))
        fd, path = tempfile.mkstemp(prefix="proc-chunk-", suffix=".jsonl", dir=self.temp_dir or None)
        os.close(fd)
        with open(path, "w", encoding="utf-8") as out:
            for r in chunk:
                out.write(json.dumps({
                    "pid": r["pid"],
                    "ppid": r["ppid"],
                    "exe": r["exe"],
                    "cmdline": r.get("cmdline"),
                    "time_iso": r["time"].isoformat(),
                    "time_epoch": r["time_epoch"],
                    "seq": r["seq"],
                }) + "\n")
        temp_files.append(path)
        self.logger.debug(f"Wrote sorted chunk {path} with {len(chunk)} records")

    def _merge_chunks(self, files):
        def file_iter(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    yield json.loads(line)

        heap = []
        iters = []
        for idx, path in enumerate(files):
            it = file_iter(path); iters.append(it)
            try:
                first = next(it)
                heap.append((first["time_epoch"], first["seq"], idx, first))
            except StopIteration:
                continue
        heapq.heapify(heap)

        while heap:
            _, _, idx, rec = heapq.heappop(heap)
            dt = datetime.fromisoformat(rec["time_iso"])
            yield {
                "pid": rec["pid"],
                "ppid": rec["ppid"],
                "exe": rec.get("exe"),
                "cmdline": rec.get("cmdline"),
                "time": dt,
                "time_epoch": rec["time_epoch"],
                "seq": rec["seq"],
            }
            try:
                nxt = next(iters[idx])
                heapq.heappush(heap, (nxt["time_epoch"], nxt["seq"], idx, nxt))
            except StopIteration:
                pass

    def sorted_events_iter(self):
        if self.assume_sorted:
            self.logger.info("Assuming input is already time-sorted (no external sort).")
            return self._iter_parsed_events()

        self.logger.info("Performing external chunked sort to guarantee chronological order...")
        chunk = []
        temp_files = []
        try:
            for rec in self._iter_parsed_events():
                chunk.append(rec)
                if len(chunk) >= self.chunk_size:
                    self._write_chunk(chunk, temp_files); chunk = []
            self._write_chunk(chunk, temp_files)
            self.logger.info(f"Created {len(temp_files)} sorted chunk file(s); merging...")
            return self._merge_with_cleanup(temp_files)
        except Exception:
            self._cleanup_temp_files(temp_files)
            raise

    def _merge_with_cleanup(self, temp_files):
        try:
            for rec in self._merge_chunks(temp_files):
                yield rec
        finally:
            self._cleanup_temp_files(temp_files)

    def _cleanup_temp_files(self, temp_files):
        for path in temp_files:
            try:
                os.remove(path)
            except Exception as e:
                self.logger.warning(f"Failed to remove temp file {path}: {e}")

    # ---------- streaming build & write (JSON outputs) ----------
    def build_and_write_streaming(self):
        events = self.sorted_events_iter()

        self.logger.info("Streaming descendant tree build (bounded memory)")
        next_node_key = 0
        next_tree_id = 0
        pid_meta = {}  # pid -> {node_key, tree_id, depth, path}

        self.logger.info(
            f"Writing outputs to directory: {os.path.abspath(self.output_dir)}\n"
            f"  - Trees JSONL: {self.output_path}\n"
            f"  - Nodes JSONL: {self.nodes_output_path}"
        )

        with open(self.output_path, "w", encoding="utf-8") as ftrees_json, \
             open(self.nodes_output_path, "w", encoding="utf-8") as fnodes_json:

            for proc in events:
                ppid_info = pid_meta.get(proc["ppid"])

                if ppid_info is None:
                    # New root
                    tree_id = next_tree_id; next_tree_id += 1
                    parent_key = None; depth = 0
                    ancestor_pids_path = ""; path = str(proc["pid"])

                    ftrees_json.write(json.dumps({
                        "tree_id": tree_id,
                        "root_pid": proc["pid"],
                        "root_time": proc["time"].isoformat(),
                        "root_exe": self._fmt_exe(proc["exe"])
                    }) + "\n")
                else:
                    tree_id = ppid_info["tree_id"]
                    parent_key = ppid_info["node_key"]
                    depth = ppid_info["depth"] + 1
                    ancestor_pids_path = ppid_info["path"]
                    path = f'{ancestor_pids_path}->{proc["pid"]}'

                node_key = next_node_key; next_node_key += 1

                fnodes_json.write(json.dumps({
                    "time": proc["time"].isoformat(),
                    "node_key": node_key,
                    "parent_key": parent_key,
                    "pid": proc["pid"],
                    "ppid": proc["ppid"],
                    "exe": self._fmt_exe(proc["exe"]),
                    "cmdline": proc.get("cmdline"),
                    "tree_id": tree_id,
                    "depth": depth,
                    "ancestor_pids_path": ancestor_pids_path,
                    "path": path
                }) + "\n")

                pid_meta[proc["pid"]] = {
                    "node_key": node_key,
                    "tree_id": tree_id,
                    "depth": depth,
                    "path": path,
                }

    # ---------- pretty TXT output (post-pass over nodes.jsonl) ----------
    def _iter_nodes_records(self):
        """Read nodes.jsonl and yield dicts with parsed types."""
        with open(self.nodes_output_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                rec = json.loads(line)
                # Normalize types
                rec["tree_id"] = int(rec["tree_id"])
                rec["node_key"] = int(rec["node_key"])
                rec["parent_key"] = None if rec["parent_key"] is None else int(rec["parent_key"])
                rec["pid"] = int(rec["pid"])
                rec["ppid"] = int(rec["ppid"])
                rec["time"] = datetime.fromisoformat(rec["time"])
                return rec  # NOTE: placeholder to satisfy type hints (will be overridden)
        # unreachable

    def _nodes_write_chunk(self, chunk, temp_files):
        if not chunk: return
        # Group by tree_id, then node_key (stable within tree)
        chunk.sort(key=lambda r: (r["tree_id"], r["node_key"]))
        fd, path = tempfile.mkstemp(prefix="nodes-chunk-", suffix=".jsonl", dir=self.temp_dir or None)
        os.close(fd)
        with open(path, "w", encoding="utf-8") as out:
            for r in chunk:
                out.write(json.dumps(r) + "\n")
        temp_files.append(path)

    def _nodes_merge_chunks(self, files):
        def file_iter(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip(): continue
                    yield json.loads(line)

        heap = []
        iters = []
        for idx, path in enumerate(files):
            it = file_iter(path); iters.append(it)
            try:
                first = next(it)
                heap.append((first["tree_id"], first["node_key"], idx, first))
            except StopIteration:
                continue
        heapq.heapify(heap)

        while heap:
            _, _, idx, rec = heapq.heappop(heap)
            yield rec
            try:
                nxt = next(iters[idx])
                heapq.heappush(heap, (nxt["tree_id"], nxt["node_key"], idx, nxt))
            except StopIteration:
                pass

    def _iter_nodes_sorted_by_tree(self):
        """External sort of nodes.jsonl by (tree_id, node_key)."""
        # Read and spill nodes in chunks to bounded memory
        temp_files = []
        chunk = []
        try:
            with open(self.nodes_output_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line: continue
                    rec = json.loads(line)
                    # normalize a couple of types for safety
                    rec["tree_id"] = int(rec["tree_id"])
                    rec["node_key"] = int(rec["node_key"])
                    chunk.append(rec)
                    if len(chunk) >= self.chunk_size:
                        self._nodes_write_chunk(chunk, temp_files); chunk = []
            self._nodes_write_chunk(chunk, temp_files)
            for rec in self._nodes_merge_chunks(temp_files):
                yield rec
        finally:
            self._cleanup_temp_files(temp_files)

    def _render_tree(self, root_key, nodes, children_map, out, header):
        """Depth-first pretty print with connectors."""
        # Header
        out.write(header + "\n")

        # connector glyphs
        if self.trees_ascii:
            elbow, tee, pipe, space = "`-- ", "|-- ", "|   ", "    "
        else:
            elbow, tee, pipe, space = "└── ", "├── ", "│   ", "    "

        def line_text(n):
            exe = n.get("exe") or ""
            if self.basename and exe:
                exe = ntpath.basename(exe)
            parts = [f"{n['pid']}"]
            if exe: parts.append(exe)
            parts.append(f"[{n['time']}]")
            if n.get("cmdline"):
                cmd = n["cmdline"].replace("\n", " ").replace("\r", " ")
                if self.trees_cmdline_truncate and len(cmd) > self.trees_cmdline_truncate:
                    cmd = cmd[: self.trees_cmdline_truncate] + "…"
                parts.append(f'— {cmd}')
            return " ".join(parts)

        def dfs(node_key, prefix_parts, is_last):
            n = nodes[node_key]
            prefix = "".join(prefix_parts[:-1]) + (elbow if is_last else tee)
            out.write(prefix + line_text(n) + "\n")

            kids = children_map.get(node_key, [])
            for i, ck in enumerate(kids):
                last_child = (i == len(kids) - 1)
                # extend prefix for children
                new_prefix_parts = prefix_parts[:-1] + ([space] if is_last else [pipe])
                new_prefix_parts.append("")  # placeholder for own connector
                dfs(ck, new_prefix_parts, last_child)

        # Print root
        root = nodes[root_key]
        out.write(line_text(root) + "\n")

        # Children of root
        kids = children_map.get(root_key, [])
        for i, ck in enumerate(kids):
            dfs(ck, [""], i == len(kids) - 1)

    def write_pretty_trees(self):
        """
        Post-pass that reads nodes.jsonl (externally sorted by tree_id),
        assembles each tree in memory, and writes a clean trees.txt.
        """
        self.logger.info(f"Writing pretty trees to {self.trees_output_path}")
        with open(self.trees_output_path, "w", encoding="utf-8") as out:
            current_tree = None
            nodes = {}
            children = {}
            root_key = None
            root_meta = None

            def flush_tree():
                if current_tree is None or root_key is None:
                    return
                header = (
                    f"=== Tree {current_tree} | root_pid={root_meta['pid']} | "
                    f"root_time={root_meta['time']} | root_exe={self._fmt_exe(root_meta.get('exe'))} ==="
                )
                self._render_tree(root_key, nodes, children, out, header)

            for rec in self._iter_nodes_sorted_by_tree():
                t = rec["tree_id"]

                if current_tree is None:
                    current_tree = t

                if t != current_tree:
                    flush_tree()
                    # reset for next tree
                    current_tree = t
                    nodes = {}
                    children = {}
                    root_key = None
                    root_meta = None

                # build structures
                nk = rec["node_key"]; pk = rec["parent_key"]
                # parse types for printing
                rec["time"] = datetime.fromisoformat(rec["time"]) if isinstance(rec["time"], str) else rec["time"]
                nodes[nk] = rec
                if pk is None:
                    root_key = nk
                    root_meta = rec
                else:
                    children.setdefault(pk, []).append(nk)

            # flush last tree
            flush_tree()
        self.logger.info("Done writing pretty trees.")

    # ---------- orchestrator ----------
    def run(self):
        self.build_and_write_streaming()
        self.write_pretty_trees()


def parse_args():
    parser = argparse.ArgumentParser(
        description="Build process trees from JSONL/CSV logs with guaranteed time ordering, JSON outputs, and pretty TXT trees."
    )
    parser.add_argument("--input", required=True, help="Path to input .jsonl or .csv")

    # Path-aware fields
    parser.add_argument("--pid-path", default="Event.EventData.NewProcessId", help="PID path or CSV column")
    parser.add_argument("--ppid-path", default="Event.EventData.ProcessId", help="PPID path or CSV column")
    parser.add_argument("--cmdline-path", default=None, help="Command line path/column (optional)")
    parser.add_argument("--exe-path", default="Event.EventData.NewProcessName", help="Executable/image path/column")
    parser.add_argument("--time-path", default="Event.System.TimeCreated.#attributes.SystemTime", help="Event time path/column")

    # Optional event filtering (omit value to process ALL)
    parser.add_argument("--event-id-path", default="Event.System.EventID", help="Event id path/column")
    parser.add_argument("--event-id-value", default=None, help="Event ID value to keep (omit to disable filtering)")

    parser.add_argument("--cmdline-truncate", type=int, default=100, help="Max chars for command line in JSON nodes (0=disable)")
    parser.add_argument("--max-depth", type=int, default=10, help="(Not strictly enforced) maximum depth")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="Log level")

    # NEW: single output option
    parser.add_argument("--output-dir", default=".", help="Directory for outputs. Files are named "
                                                          f"'{DEFAULT_OUTPUT_FILENAME}', "
                                                          f"'{DEFAULT_NODES_FILENAME}', and "
                                                          f"'{DEFAULT_TREES_FILENAME}'.")

    # Pretty TXT output formatting
    parser.add_argument("--trees-ascii", action="store_true", help="Use ASCII connectors instead of Unicode")
    parser.add_argument("--trees-cmdline-truncate", type=int, default=120,
                        help="Max chars for cmdline in TXT (0=disable)")

    parser.add_argument("--basename", action="store_true", help="Only show process basename for exe")

    # External sort / input
    parser.add_argument("--chunk-size", type=int, default=200000, help="Records per sorted chunk (memory control)")
    parser.add_argument("--temp-dir", default=None, help="Directory for temporary chunk files")
    parser.add_argument("--assume-sorted", action="store_true", help="Skip external sort if input is already time-ordered")
    parser.add_argument("--input-format", choices=["auto", "jsonl", "csv"], default="auto",
                        help="Force input format; default 'auto' uses file extension")

    return parser.parse_args()


def setup_logging(log_level):
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format="%(asctime)s [%(levelname)s] %(message)s",
    )


def main():
    args = parse_args()
    setup_logging(args.log_level)

    builder = ProcessTreeBuilder(
        input_path=args.input,
        pid_path=args.pid_path,
        ppid_path=args.ppid_path,
        cmdline_path=args.cmdline_path,
        cmdline_truncate=args.cmdline_truncate,
        max_depth=args.max_depth,
        exe_path=args.exe_path,
        time_path=args.time_path,
        event_id_path=args.event_id_path,
        event_id_value=args.event_id_value,
        output_dir=args.output_dir,  # NEW: single output location
        basename=args.basename,
        chunk_size=args.chunk_size,
        temp_dir=args.temp_dir,
        assume_sorted=args.assume_sorted,
        input_format=args.input_format,
        trees_ascii=args.trees_ascii,
        trees_cmdline_truncate=args.trees_cmdline_truncate,
    )

    builder.run()


if __name__ == "__main__":
    main()
