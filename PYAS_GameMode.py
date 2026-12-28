from PYAS_Diagnostics import log_exception
import ctypes
import threading


GAME_MODE_POLL_SECONDS = 2.0
QUNS_RUNNING_D3D_FULL_SCREEN = 3

_MONITOR_CREATION_LOCK = threading.RLock()


class GameModeMixin:
    def _is_d3d_fullscreen(self):
        try:
            dll = getattr(self, "_game_mode_shell32", None)
            if dll is None:
                dll = ctypes.WinDLL("shell32", use_last_error=True)
                query = dll.SHQueryUserNotificationState
                query.argtypes = [ctypes.POINTER(ctypes.c_int)]
                query.restype = ctypes.c_long
                self._game_mode_shell32 = dll

            state = ctypes.c_int(0)
            hr = dll.SHQueryUserNotificationState(ctypes.byref(state))
            return bool(hr >= 0 and state.value == QUNS_RUNNING_D3D_FULL_SCREEN)
        except Exception:
            log_exception("PYAS_GameMode._is_d3d_fullscreen")
            return False

    def _game_mode_notification_muted(self):
        try:
            with self.lock_config:
                if getattr(self, "_game_mode_active", False):
                    self._game_mode_muted_count = getattr(self, "_game_mode_muted_count", 0) + 1
                    return True
                return False
        except Exception:
            log_exception("PYAS_GameMode._game_mode_notification_muted")
            return False

    def _game_mode_summary_text(self, count):
        title = self._loc(
            {
                "traditional_switch": "遊戲模式",
                "simplified_switch": "游戏模式",
                "english_switch": "Game Mode",
                "japanese_switch": "ゲームモード",
                "korean_switch": "게임 모드",
                "french_switch": "Mode Jeu",
                "spanish_switch": "Modo Juego",
                "hindi_switch": "गेम मोड",
                "arabic_switch": "وضع اللعبة",
                "russian_switch": "Игровой режим",
                "slovenian_switch": "Igralni način",
                "german_switch": "Spielmodus",
            }
        )
        messages = {
            "traditional_switch": f"遊戲模式期間已靜默 {count} 則防護通知，詳情請查看日誌。",
            "simplified_switch": f"游戏模式期间已静默 {count} 条防护通知，详情请查看日志。",
            "english_switch": f"{count} protection notification(s) were silenced during Game Mode. See logs for details.",
            "japanese_switch": f"ゲームモード中に {count} 件の保護通知を保留しました。詳細はログをご確認ください。",
            "korean_switch": f"게임 모드 중 {count}개의 보호 알림이 보류되었습니다. 자세한 내용은 로그를 확인하세요.",
            "french_switch": f"{count} notification(s) de protection masquée(s) en mode Jeu. Voir les journaux.",
            "spanish_switch": f"Se silenciaron {count} notificación(es) de protección en Modo Juego. Consulte los registros.",
            "hindi_switch": f"गेम मोड के दौरान {count} सुरक्षा सूचनाएँ चुप कराई गईं। विवरण के लिए लॉग देखें।",
            "arabic_switch": f"تم كتم {count} إشعار حماية أثناء وضع اللعبة. راجع السجلات للتفاصيل.",
            "russian_switch": f"В игровом режиме скрыто уведомлений защиты: {count}. Подробности в журнале.",
            "slovenian_switch": f"V igralnem načinu je bilo utišanih {count} obvestil zaščite. Podrobnosti v dnevniku.",
            "german_switch": f"{count} Schutzbenachrichtigung(en) im Spielmodus stummgeschaltet. Details im Protokoll.",
        }
        return title, self._loc(messages)

    def _evaluate_game_mode(self):
        with self.lock_config:
            if getattr(self, "closing", False):
                manual = False
                auto = False
            else:
                manual = bool(self.pyas_config.get("game_mode_switch", False))
                auto = bool(self.pyas_config.get("game_auto_switch", False))

        fullscreen = self._is_d3d_fullscreen() if auto else False
        target_active = bool(manual or (auto and fullscreen))

        summary_count = 0
        with self.lock_config:
            was_active = bool(getattr(self, "_game_mode_active", False))
            self._game_mode_active = target_active
            if was_active and not target_active:
                summary_count = int(getattr(self, "_game_mode_muted_count", 0))
                self._game_mode_muted_count = 0

        if summary_count > 0 and not getattr(self, "closing", False):
            title, message = self._game_mode_summary_text(summary_count)
            try:
                self.show_notification(title, message)
            except Exception as e:
                log_exception("PYAS_GameMode._evaluate_game_mode")
                self.write_log("WARN", "Game Mode", detail=str(e), success=False)

        return target_active

    def _apply_game_mode_switches(self):
        self._evaluate_game_mode()
        with self.lock_config:
            enabled = bool(
                self.pyas_config.get("game_mode_switch")
                or self.pyas_config.get("game_auto_switch")
            )
            active = bool(getattr(self, "_game_mode_active", False))

        if (enabled or active) and not getattr(self, "closing", False):
            self._ensure_game_mode_monitor()

        self._get_game_mode_wake().set()

        icon = getattr(self, "tray_icon", None)
        if icon is not None:
            try:
                icon.update_menu()
            except Exception:
                log_exception("PYAS_GameMode._apply_game_mode_switches.update_menu")

        return True

    def _get_game_mode_wake(self):
        wake = getattr(self, "_game_mode_wake_event", None)
        if wake is None:
            with _MONITOR_CREATION_LOCK:
                wake = getattr(self, "_game_mode_wake_event", None)
                if wake is None:
                    wake = threading.Event()
                    self._game_mode_wake_event = wake
        return wake

    def _ensure_game_mode_monitor(self):
        if getattr(self, "closing", False):
            return None

        with _MONITOR_CREATION_LOCK:
            thread = getattr(self, "_game_mode_monitor_thread_obj", None)
            if thread is not None and thread.is_alive():
                return thread

            thread = threading.Thread(
                target=self.game_mode_monitor_thread,
                name="PYAS.GameMode",
                daemon=True,
            )
            self._game_mode_monitor_thread_obj = thread
            thread.start()
            return thread

    def game_mode_monitor_thread(self):
        try:
            wake = self._get_game_mode_wake()
            while not getattr(self, "closing", False):
                active = self._evaluate_game_mode()
                with self.lock_config:
                    enabled = bool(
                        self.pyas_config.get("game_mode_switch")
                        or self.pyas_config.get("game_auto_switch")
                    )
                if not enabled and not active:
                    break
                wake.wait(GAME_MODE_POLL_SECONDS)
                wake.clear()
        except Exception:
            log_exception("PYAS_GameMode.game_mode_monitor_thread")
