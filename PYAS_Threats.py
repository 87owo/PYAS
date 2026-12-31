from PYAS_Diagnostics import log_exception
import os
import time
import shutil


class ThreatMixin:
    def add_list_files(self, list_key, paths):
        if list_key not in ("quarantine", "white_list") or not isinstance(paths, list):
            return {}
        if not all(
            isinstance(path, str) and os.path.isabs(path) and os.path.splitdrive(path)[0]
            for path in paths
        ):
            return {}

        outcomes = {}
        self._change_named_list(list_key, paths, "add", None, outcomes)
        return {
            path: outcomes.get(os.path.normcase(os.path.normpath(path)), "failed")
            for path in paths
        }

    def manage_named_list(self, list_key, files, action="add", lock_func=None):
        return self._change_named_list(list_key, files, action, lock_func)

    def _change_named_list(self, list_key, files, action, lock_func, outcomes=None):
        if list_key == "game_list":
            return self._games.change(files, action)
        if list_key == "quarantine" and lock_func is None:
            lock_func = self._lock_file

        norm_paths = self.norm_path(files or [], must_exist=False)

        if isinstance(norm_paths, str):
            norm_paths = [norm_paths] if norm_paths else []

        if not norm_paths:
            return 0

        if list_key == "custom_rule":
            acted_items = []
            os.makedirs(self.path_rules, exist_ok=True)

            for file_path in norm_paths:
                if action == "add":
                    if os.path.exists(file_path) and file_path.lower().endswith(".json"):
                        dest = os.path.join(self.path_rules, os.path.basename(file_path))

                        if file_path != dest:
                            try:
                                shutil.copy2(file_path, dest)
                                acted_items.append(dest)

                            except Exception:
                                log_exception("PYAS_Threats.ThreatMixin.manage_named_list")
                                pass
                        else:
                            acted_items.append(dest)

                elif action == "remove":
                    try:
                        if os.path.exists(file_path):
                            os.remove(file_path)

                        acted_items.append(file_path)
                    except Exception:
                        log_exception("PYAS_Threats.ThreatMixin.manage_named_list")
                        pass

            if acted_items and getattr(self, "driver_port", None):
                self.clear_driver_rules()

                for f in os.listdir(self.path_rules):
                    if f.lower().endswith(".json"):
                        self._load_driver_rule_file(os.path.join(self.path_rules, f))

            return len(acted_items)

        if action == "add":
            return self._add_protection_files(list_key, norm_paths, lock_func, outcomes)

        acted_items = []

        with self.lock_config:
            target_list = self.pyas_config.setdefault(list_key, [])

            if action == "remove":
                norm_paths_case = {os.path.normcase(p) for p in norm_paths}
                new_list = []

                for item in target_list:
                    val = item.get("file", "") if isinstance(item, dict) else item

                    if val:
                        np = self.norm_path(val, must_exist=False)

                        if np and os.path.normcase(np) in norm_paths_case:
                            if lock_func:
                                lock_func(val, False)

                            acted_items.append(val)

                            if list_key == "white_list":
                                is_directory = (
                                    item.get("is_dir") if isinstance(item, dict) else None
                                )
                                self.sync_driver_whitelist(val, False, is_directory)

                            continue

                    new_list.append(item)

                target_list[:] = new_list

            if acted_items and not self.save_config():
                return 0

        return len(acted_items)

    def _add_protection_files(self, list_key, norm_paths, lock_func, outcomes):
        with self.lock_config:
            target_list = self.pyas_config.setdefault(list_key, [])
            additions = []
            indexed = {}
            for item in target_list:
                value = item.get("file") if isinstance(item, dict) else item
                if value:
                    normalized = self.norm_path(value, must_exist=False)
                    if normalized:
                        indexed[os.path.normcase(normalized)] = None

            for path in norm_paths:
                path_key = os.path.normcase(path)
                if path_key in indexed:
                    if outcomes is not None and indexed[path_key] is None:
                        outcomes.setdefault(path_key, "existing")
                    continue

                if outcomes is not None and not os.path.isfile(path):
                    outcomes[path_key] = "failed"
                    continue

                new_item = {"file": path, "time": time.time()}
                if list_key == "white_list":
                    new_item["is_dir"] = os.path.isdir(path)

                additions.append(new_item)
                indexed[path_key] = new_item

            if not additions:
                return 0

            paths = [item["file"] for item in additions]
            other_key = {"white_list": "quarantine", "quarantine": "white_list"}.get(list_key)
            other_list = self.pyas_config.get(other_key, []) if other_key else []
            selected = {os.path.normcase(path) for path in paths}
            removed = []
            retained = []
            for item in other_list:
                value = item.get("file") if isinstance(item, dict) else item
                normalized = self.norm_path(value, must_exist=False) if value else None
                if normalized and os.path.normcase(normalized) in selected:
                    removed.append(item)
                else:
                    retained.append(item)

            if list_key == "quarantine" and lock_func:
                for path in paths:
                    locked = lock_func(path, True)
                    if outcomes is not None and not locked:
                        key = os.path.normcase(path)
                        with self.lock_file_ops:
                            outcomes[key] = "pending" if key in self.pending_file_locks else "failed"

            target_list.extend(additions)
            if removed:
                self.pyas_config[other_key] = retained
            try:
                saved = self.save_config()
            except Exception:
                log_exception("PYAS_Threats.ThreatMixin._add_protection_files")
                saved = False

            if not saved:
                if list_key == "quarantine":
                    for item in removed:
                        value = item["file"] if isinstance(item, dict) else item
                        self.sync_driver_whitelist(value, False)
                else:
                    del target_list[-len(additions):]
                    if removed:
                        self.pyas_config[other_key] = other_list
                if outcomes is not None:
                    for path in paths:
                        outcomes[os.path.normcase(path)] = "save_failed"
                return 0

            for item in removed:
                path = item["file"] if isinstance(item, dict) else item
                if other_key == "quarantine":
                    self._lock_file(path, False)
                else:
                    directory = item.get("is_dir") if isinstance(item, dict) else None
                    self.sync_driver_whitelist(path, False, directory)

            for item in additions:
                path = item["file"]
                key = os.path.normcase(path)
                if list_key == "white_list":
                    synced = self.sync_driver_whitelist(path, True, item["is_dir"])
                    if outcomes is not None and getattr(self, "driver_port", None) and not synced:
                        outcomes[key] = "failed"
                if outcomes is not None:
                    outcomes.setdefault(key, "applied")

            self.write_log(
                "INFO", "Config Update", detail=f"List [{list_key}] add: {paths}"
            )
            return len(paths)

    def remove_list_items(self, list_key, paths_to_remove):
        if list_key in ("custom_rule", "game_list"):
            return self.manage_named_list(list_key, paths_to_remove, action="remove") > 0

        with self.lock_config:
            target_list = self.pyas_config.get(list_key, [])
            original_len = len(target_list)

            norm_paths_to_remove = set()

            for p in paths_to_remove:
                np = self.norm_path(p, must_exist=False)

                if np:
                    norm_paths_to_remove.add(os.path.normcase(np))

            if list_key == "quarantine":
                for item in target_list:
                    val = item.get("file") if isinstance(item, dict) else item

                    if val:
                        np = self.norm_path(val, must_exist=False)

                        if np and os.path.normcase(np) in norm_paths_to_remove:
                            self._lock_file(val, False)

            new_list = []
            removed_items = []

            for item in target_list:
                val = (
                    item.get("file") or item.get("exe") or item.get("title")
                    if isinstance(item, dict)
                    else item
                )

                if val:
                    np = self.norm_path(val, must_exist=False)

                    if np and os.path.normcase(np) in norm_paths_to_remove:
                        removed_items.append(val)

                        if list_key == "white_list":
                            is_directory = item.get("is_dir") if isinstance(item, dict) else None
                            self.sync_driver_whitelist(val, False, is_directory)

                        continue

                new_list.append(item)

            self.pyas_config[list_key] = new_list

            if len(self.pyas_config[list_key]) < original_len:
                self.write_log(
                    "INFO", "Config Update", detail=f"List [{list_key}] remove: {removed_items}"
                )
                return self.save_config()

        return False

    def _listed_extract_sources(self, list_key, paths):
        with self.lock_config:
            entries = list(self.pyas_config.get(list_key, []))

        allowed = {}
        for entry in entries:
            value = entry.get("file") if isinstance(entry, dict) else entry
            if isinstance(value, str):
                path = self.norm_path(value, must_exist=False)
                if path:
                    allowed[os.path.normcase(path)] = path

        sources = {}
        for value in paths:
            if isinstance(value, str):
                path = self.norm_path(value, must_exist=False)
                if path and os.path.normcase(path) in allowed:
                    sources[os.path.normcase(path)] = allowed[os.path.normcase(path)]

        return list(sources.values())

    def extract_list_items(self, list_key, paths):
        if list_key not in ("white_list", "quarantine") or not isinstance(paths, (list, tuple)):
            return False

        sources = self._listed_extract_sources(list_key, paths)
        if not sources:
            return False

        selected = self.select_folder()
        if not selected or not os.path.isdir(selected[0]):
            return False

        dest_dir = os.path.realpath(selected[0])
        still_listed = set(self._listed_extract_sources(list_key, sources))
        extracted_count = 0

        for src in sources:
            if src not in still_listed or not os.path.exists(src):
                continue
            if self._is_reparse_point(src) or not self.path_equal(src, os.path.realpath(src)):
                continue

            base_name = os.path.basename(src)
            target_path = os.path.join(dest_dir, base_name)

            if os.path.exists(target_path):
                name, ext = os.path.splitext(base_name)
                counter = 1

                while os.path.exists(target_path):
                    target_path = os.path.join(dest_dir, f"{name} ({counter}){ext}")
                    counter += 1

            was_locked = False
            src_norm = os.path.normcase(src)
            src_dir = src_norm + os.sep

            with self.lock_file_ops:
                for locked_path in self.virus_lock:
                    locked_norm = os.path.normcase(locked_path)

                    if locked_norm == src_norm or locked_norm.startswith(src_dir):
                        was_locked = True
                        break

                if was_locked:
                    self._lock_file(src, False)

            try:
                if os.path.isdir(src):
                    src_root = os.path.normcase(os.path.realpath(src))
                    dest_root = os.path.normcase(dest_dir)
                    if dest_root == src_root or dest_root.startswith(src_root.rstrip(os.sep) + os.sep):
                        continue
                    shutil.copytree(
                        src, target_path,
                        ignore=lambda directory, names: [
                            name for name in names if self._is_reparse_point(os.path.join(directory, name))
                        ],
                    )
                else:
                    with open(src, "rb") as source, open(target_path, "xb") as target:
                        shutil.copyfileobj(source, target)
                    shutil.copystat(src, target_path)

                extracted_count += 1
                self.write_log("INFO", "File Extract", source=src, target=target_path, operate=True)

            except Exception as e:
                log_exception("PYAS_Threats.ThreatMixin.extract_list_items")
                self.write_log(
                    "WARN", "extract_list_items", source=src, detail=str(e), success=False
                )
            finally:
                if was_locked:
                    self._lock_file(src, True)

        return extracted_count > 0
