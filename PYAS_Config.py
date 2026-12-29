from PYAS_Diagnostics import log_exception
import os
import copy
import json
import threading
from PYAS_Storage import atomic_write_json
from PYAS_WindowsPaths import machine_state_path, write_machine_config


STARTUP_LANGUAGES = frozenset((
    "traditional_switch", "simplified_switch", "english_switch",
    "japanese_switch", "korean_switch", "french_switch", "spanish_switch",
    "hindi_switch", "arabic_switch", "russian_switch", "slovenian_switch",
    "german_switch",
))


class ConfigMixin:
    def _loc(self, text_dict):
        with self.lock_config:
            lang = (
                self.pyas_config.get("language", "traditional_switch")
                if hasattr(self, "pyas_config")
                else "traditional_switch"
            )

        return text_dict.get(lang, text_dict.get("traditional_switch", ""))

    def _write_config_log(self, *args, **kwargs):
        try:
            self.write_log(*args, **kwargs)
        except Exception:
            log_exception("PYAS_Config.ConfigMixin._write_config_log")

    def _config_storage_path(self):
        if getattr(self, "_validate_machine_config", False):
            return machine_state_path("Config.json")
        return self.file_config

    def load_config(self):
        with self.lock_config:
            try:
                path = self._config_storage_path()
            except OSError as error:
                self.pyas_config = copy.deepcopy(self.pyas_default)
                log_exception("PYAS_Config.ConfigMixin.load_config")
                self._write_config_log("WARN", "load_config", detail=str(error), success=False)
                return

            if not os.path.exists(path):
                self.pyas_config = copy.deepcopy(self.pyas_default)
                args = getattr(self, "args_pyas", ())
                for flag, language in zip(args, args[1:]):
                    if flag == "-lang" and language in STARTUP_LANGUAGES:
                        self.pyas_config["language"] = language
                        break

                self._write_config_log("INFO", "Config Update", detail="Create default config")
                self.save_config()

            else:
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        self.pyas_config = copy.deepcopy(self.pyas_default)
                        self.pyas_config.update(data)

                    self.pyas_config["version"] = self.pyas_default["version"]
                    whitelist_metadata_updated = False

                    for item in self.pyas_config.get("white_list", []):
                        if not isinstance(item, dict) or not item.get("file") or "is_dir" in item:
                            continue

                        item_path = self.norm_path(item["file"], must_exist=False)

                        if item_path and os.path.exists(item_path):
                            item["is_dir"] = os.path.isdir(item_path)
                            whitelist_metadata_updated = True

                    if whitelist_metadata_updated:
                        self.save_config()
                except Exception as e:
                    log_exception("PYAS_Config.ConfigMixin.load_config:40")
                    self.pyas_config = copy.deepcopy(self.pyas_default)
                    self._write_config_log("WARN", "load_config", detail=str(e), success=False)

    def save_config(self, *, reset=False):
        with self.lock_config:
            try:
                config = self.pyas_default if reset else self.pyas_config
                pending = getattr(self, "_pending_config_update", None)

                if not reset and pending is not None:
                    key, existed, previous_value = pending
                    config = config.copy()

                    if existed:
                        config[key] = previous_value
                    else:
                        config.pop(key, None)

                if getattr(self, "_validate_machine_config", False):
                    write_machine_config(config, reset=reset)
                else:
                    atomic_write_json(self._config_storage_path(), config)
                return True
            except Exception as error:
                log_exception("PYAS_Config.ConfigMixin.save_config:49")
                self._write_config_log("WARN", "save_config", detail=str(error), success=False)
                return False

    def update_config(self, key, value):
        if key in ("theme", "language"):
            if not isinstance(value, str):
                return None
        elif key in (
            "first_launch", "process_switch", "suspend_switch", "load_switch",
            "document_switch", "system_switch", "network_switch", "driver_switch",
            "sensitive_switch", "extension_switch", "cloud_switch", "suffix_switch",
            "autostart_switch", "context_switch",
        ):
            if not isinstance(value, bool):
                return None
        else:
            return None

        with self.lock_update:
            with self.lock_config:
                existed = key in self.pyas_config
                old_value = self.pyas_config.get(key)
                if key == "driver_switch" and getattr(self, "closing", False):
                    return old_value

                if old_value == value:
                    verify_first_launch = value is True and self.pyas_config.get("first_launch", False)
                else:
                    defer_driver_disable = key == "driver_switch" and not value
                    pending = (key, existed, old_value)
                    self._pending_config_update = pending
                    if not defer_driver_disable:
                        self.pyas_config[key] = value

            if old_value == value:
                if verify_first_launch and key == "autostart_switch":
                    verified = self.autostart_mode == "task" or self.manage_autostart(True)
                    return True if verified else None
                if verify_first_launch and key == "context_switch":
                    return True if self.register_context_menu(True) else None
                return value

            def apply_switch(state):
                if key == "cloud_switch":
                    with self.lock_config:
                        if state:
                            self.cloud_cancel_event = threading.Event()
                        else:
                            self.cloud_cancel_event.set()
                elif (
                    key in ("process_switch", "document_switch", "system_switch", "network_switch")
                    and state
                ):
                    target = {
                        "process_switch": self.protect_proc_thread,
                        "document_switch": self.protect_file_thread,
                        "system_switch": self.protect_system_thread,
                        "network_switch": self.protect_net_thread,
                    }[key]
                    self.start_feature_thread(target, key)
                elif key == "driver_switch":
                    if state:
                        created_decoys = []
                        ensure_decoys = getattr(self, "ensure_ransom_decoys", None)
                        if callable(ensure_decoys):
                            try:
                                created = ensure_decoys()
                                if isinstance(created, list):
                                    created_decoys = created
                            except Exception:
                                log_exception("PYAS_Config.ConfigMixin.update_config.decoys")
                        if self.install_system_driver() and self.start_driver_listener(
                            wait_ready=True
                        ):
                            return True

                        self.stop_system_driver()
                        if created_decoys:
                            remove_decoys = getattr(self, "remove_ransom_decoys", None)
                            if callable(remove_decoys):
                                try:
                                    remove_decoys(created_decoys)
                                except Exception:
                                    log_exception("PYAS_Config.ConfigMixin.update_config.decoy_cleanup")
                        return False

                    return bool(self.stop_system_driver())
                elif key == "context_switch":
                    return self.register_context_menu(state) is not False
                elif key == "autostart_switch":
                    return bool(self.manage_autostart(state))
                elif key == "document_switch" and not state:
                    self._cancel_pending_file_scans()
                elif key == "suspend_switch" and not state:
                    with self.lock_proc:
                        for handle in list(getattr(self, "suspended_procs", ())):
                            if self.ntdll.NtResumeProcess(handle) != 0:
                                raise OSError("Could not resume suspended process")

                            self.suspended_procs.discard(handle)

                return True

            action_succeeded = False

            try:
                if key in ("extension_switch", "sensitive_switch"):
                    with self.lock_file_ops:
                        self.hash_cache.clear()

                action_succeeded = apply_switch(value)

                if not action_succeeded:
                    raise RuntimeError(f"Could not apply {key}")

                with self.lock_config:
                    self.pyas_config[key] = value
                    self._pending_config_update = None

                    if self.save_config() is False:
                        self._pending_config_update = pending
                        raise OSError("Could not persist configuration")

                self._write_config_log("INFO", "Config Update", detail=f"[{key}] {old_value} -> {value}")

                if key == "language" and self.tray_icon:
                    try:
                        self.tray_icon.update_menu()
                    except Exception:
                        log_exception("PYAS_Config.ConfigMixin.update_config:116")
                        pass

                return value
            except Exception as error:
                log_exception("PYAS_Config.ConfigMixin.update_config:119")
                self._write_config_log("WARN", "Config Update", detail=f"[{key}] {error}", success=False)

                with self.lock_config:
                    if existed:
                        self.pyas_config[key] = old_value
                    else:
                        self.pyas_config.pop(key, None)

                if action_succeeded:
                    try:
                        if apply_switch(old_value) is False:
                            raise RuntimeError(f"Could not roll back {key}")
                    except Exception as rollback_error:
                        log_exception("PYAS_Config.ConfigMixin.update_config:127")
                        self._write_config_log(
                            "WARN",
                            "Config Rollback",
                            detail=f"[{key}] {rollback_error}",
                            success=False,
                        )

                        if key == "driver_switch":
                            with self.lock_config:
                                self.pyas_config[key] = bool(self.check_system_driver())

                if self._window:
                    try:
                        self._window.evaluate_js(
                            f"if(window.revertSwitch) window.revertSwitch({json.dumps(key)});"
                        )
                    except Exception:
                        log_exception("PYAS_Config.ConfigMixin.update_config:135")
                        pass

                return self.pyas_config.get(key, old_value)
            finally:
                with self.lock_config:
                    self._pending_config_update = None

    def get_config(self):
        with self.lock_config:
            cfg = self.pyas_config.copy()
            api_key = cfg.pop("api_key", None)
            cfg["api_key_configured"] = isinstance(api_key, str) and bool(api_key.strip())
            cfg["autostart_mode"] = self.autostart_mode

            rules = []

            if os.path.exists(self.path_rules):
                for f in os.listdir(self.path_rules):
                    if f.lower().endswith(".json"):
                        fp = os.path.join(self.path_rules, f)
                        rules.append({"file": fp, "time": os.path.getmtime(fp)})

            cfg["custom_rule"] = rules
            return cfg

    def reset_config(self):
        with self.lock_update:
            with self.lock_config:
                defaults = copy.deepcopy(self.pyas_default)
                if self.save_config(reset=True) is False:
                    return False
                self.pyas_config = defaults

                self._write_config_log("INFO", "Config Update", detail="Reset to default")

        return True
