from PYAS_Diagnostics import log_exception
import mmap
import os
import yara


class RuleScanner:
    def __init__(self):
        self.rules = None
        self.network = []

    def load_path(self, path, callback=None):
        yara_files = {}

        for root, _, files in os.walk(path):
            for file in files:

                full_path = os.path.join(root, file)

                if callback:
                    callback(full_path)

                ext = os.path.splitext(file)[1].lower()

                if ext in (".yara", ".yar"):
                    namespace = os.path.relpath(full_path, path).replace(os.sep, "_")
                    yara_files[namespace] = full_path

                elif ext in (".yc", ".yrc"):
                    self.load_compiled_rule(full_path)

                elif ext in (".ip", ".txt"):
                    self.load_network_list(full_path)

        if yara_files:
            self.compile_all_rules(yara_files)

    @staticmethod
    def _needs_wide_path(path):
        return os.name == "nt" and (not os.fsdecode(path).isascii() or len(path) >= 260)

    def load_compiled_rule(self, file):
        try:
            if self._needs_wide_path(file):
                with open(file, "rb") as stream:
                    self.rules = yara.load(file=stream)
            else:
                self.rules = yara.load(file)
        except Exception:
            log_exception("PYAS_Rules.RuleScanner.load_compiled_rule:38")
            pass

    def load_network_list(self, file):
        try:
            with open(file, "r", encoding="utf-8", errors="ignore") as f:
                self.network.extend(line.strip() for line in f if line.strip())
        except Exception:
            log_exception("PYAS_Rules.RuleScanner.load_network_list:45")
            pass

    def compile_all_rules(self, file_map):
        try:
            if any(self._needs_wide_path(path) for path in file_map.values()):
                sources = {}
                for namespace, path in file_map.items():
                    with open(path, encoding="utf-8-sig") as stream:
                        sources[namespace] = stream.read()
                self.rules = yara.compile(sources=sources)
            else:
                self.rules = yara.compile(filepaths=file_map)
        except Exception:
            log_exception("PYAS_Rules.RuleScanner.compile_all_rules:51")
            pass

    def yara_scan(self, file_path):
        try:
            if not self.rules:
                return False, False

            path = os.fspath(file_path)
            if self._needs_wide_path(path):
                with open(path, "rb") as stream:
                    if os.fstat(stream.fileno()).st_size:
                        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
                            matches = self.rules.match(data=view)
                    else:
                        matches = self.rules.match(data=b"")
            else:
                matches = self.rules.match(filepath=path)

            if matches:
                rule_name = str(matches[0])

                try:
                    label = rule_name.split("_")[0]
                    platform = rule_name.split("_")[1]
                    family = rule_name.split("_")[2]

                    return f"{label}:{platform}/{family}.{len(matches)}!yr", 100
                except Exception:
                    log_exception("PYAS_Rules.RuleScanner.yara_scan:70")
                    return rule_name, 100

            return False, False
        except Exception:
            log_exception("PYAS_Rules.RuleScanner.yara_scan:74")
            return False, False

    def yara_mem_scan(self, pid):
        try:
            if not self.rules:
                return False, False

            matches = self.rules.match(pid=pid)

            if matches:
                rule_name = str(matches[0])

                try:
                    label = rule_name.split("_")[0]
                    platform = rule_name.split("_")[1]
                    family = rule_name.split("_")[2]

                    return f"{label}:{platform}/{family}.{len(matches)}!ym", 100
                except Exception:
                    log_exception("PYAS_Rules.RuleScanner.yara_mem_scan:91")
                    return rule_name, 100

            return False, False
        except Exception:
            log_exception("PYAS_Rules.RuleScanner.yara_mem_scan:95")
            return False, False
