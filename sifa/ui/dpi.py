"""Windows high-DPI support."""
import sys


def enable_dpi_awareness():
    """Tell Windows this app handles high-DPI itself; otherwise it is bitmap-scaled and looks blurry."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # system DPI aware
        except Exception:  # noqa  (older Windows)
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:  # noqa
        pass
