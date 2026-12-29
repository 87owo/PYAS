import logging


def enable_native_drag(window):
    control = window.native.webview
    logger = logging.getLogger("PYAS.UI")

    def watch_visibility(view):
        from System.Windows.Forms import FormWindowState

        form = view.FindForm()
        last_hidden = None
        try:
            from Microsoft.Web.WebView2.Core import CoreWebView2MemoryUsageTargetLevel as Level
        except ImportError:
            Level = None

        def update_level(sender=None, args=None):
            nonlocal last_hidden
            if view.IsDisposed or not view.CoreWebView2:
                return
            hidden = not form.Visible or form.WindowState == FormWindowState.Minimized
            if hidden == last_hidden:
                return
            core = view.CoreWebView2
            try:
                core.PostWebMessageAsJson('[["onListVisibility",false]]' if hidden else '[["onListVisibility",true]]')
                last_hidden = hidden
            except Exception:
                logger.exception("Could not signal list visibility")
            if Level is not None and hasattr(core, "MemoryUsageTargetLevel"):
                try:
                    core.MemoryUsageTargetLevel = Level.Low if hidden else Level.Normal
                except Exception:
                    logger.debug("WebView2 memory target unavailable", exc_info=True)

        if form:
            form.VisibleChanged += update_level
            form.SizeChanged += update_level
            view.NavigationCompleted += update_level
            update_level()

    def configure(sender, event):
        if event is not None and not event.IsSuccess:
            return
        try:
            watch_visibility(sender)
        except Exception:
            logger.debug("WebView2 memory target unavailable", exc_info=True)
        try:
            sender.CoreWebView2.Settings.IsNonClientRegionSupportEnabled = True
            logger.info("WebView2 native window dragging enabled")
        except Exception:
            logger.exception("Could not enable WebView2 native window dragging")

    if control.CoreWebView2 is not None:
        configure(control, None)
    else:
        control.CoreWebView2InitializationCompleted += configure
