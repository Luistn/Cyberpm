"""Hide Tk windows without disturbing running tasks, with an X11 restore hotkey."""
import ctypes as c
import tkinter as tk


class RestoreHotkey:
    def __init__(self):
        self.connection = None
        try:
            self.x11 = x11 = c.CDLL('libX11.so.6')
        except OSError:
            return
        signatures = {
            'XOpenDisplay': ([c.c_char_p], c.c_void_p),
            'XDefaultRootWindow': ([c.c_void_p], c.c_ulong),
            'XKeysymToKeycode': ([c.c_void_p, c.c_ulong], c.c_ubyte),
            'XGrabKey': ([c.c_void_p, c.c_int, c.c_uint, c.c_ulong, c.c_int, c.c_int, c.c_int], c.c_int),
            'XSync': ([c.c_void_p, c.c_int], c.c_int),
            'XSetErrorHandler': ([c.c_void_p], c.c_void_p),
            'XCheckTypedEvent': ([c.c_void_p, c.c_int, c.c_void_p], c.c_int),
            'XCloseDisplay': ([c.c_void_p], c.c_int),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(x11, name)
            function.argtypes = arguments
            function.restype = result
        self.connection = x11.XOpenDisplay(None)
        if not self.connection:
            return
        key = x11.XKeysymToKeycode(self.connection, ord('b'))
        if not key:
            self.close()
            return
        root = x11.XDefaultRootWindow(self.connection)
        errors = []

        @c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_void_p)
        def capture_error(_display, _event):
            errors.append(True)
            return 0

        previous = x11.XSetErrorHandler(c.cast(capture_error, c.c_void_p))
        try:
            # ControlMask with optional Caps Lock and Num Lock on the Kali X11 layout.
            for modifiers in (4, 6, 20, 22):
                x11.XGrabKey(self.connection, key, modifiers, root, 0, 1, 1)
            x11.XSync(self.connection, 0)
        finally:
            x11.XSetErrorHandler(previous)
        if errors:
            self.close()

    def pressed(self):
        # XEvent is a union with room for 24 longs. An isolated connection receives only this grab.
        event = (c.c_long * 24)()
        return self.connection and self.x11.XCheckTypedEvent(self.connection, 2, c.byref(event))

    def close(self):
        if self.connection:
            self.x11.XCloseDisplay(self.connection)
            self.connection = None


class WindowVisibility:
    def __init__(self, root):
        self.root = root
        self.windows = []
        self.hotkey = None
        self.focus = None
        self.tag = 'CyberpmVisibility'
        root.bind_class(self.tag, '<Control-a>', self.hide)
        root.bind_class(self.tag, '<Control-b>', self.restore)
        root.bind_all('<Map>', self.add_bindtag, add='+')
        root.bind('<Map>', self.restore_from_taskbar, add='+')
        root.bind('<Destroy>', self.cleanup, add='+')

    def add_bindtag(self, event):
        widget = event.widget
        if not isinstance(widget, tk.Misc):
            return
        tags = widget.bindtags()
        if self.tag not in tags:
            widget.bindtags((self.tag, *tags))
        if self.windows and isinstance(widget, tk.Toplevel):
            if all(widget is not window for window, _ in self.windows):
                self.windows.append((widget, widget.state()))
            widget.withdraw()

    def top_levels(self, widget):
        for child in widget.winfo_children():
            if isinstance(child, tk.Toplevel):
                yield child
            yield from self.top_levels(child)

    def hide(self, _event=None):
        if self.windows:
            return 'break'
        self.focus = self.root.focus_get()
        self.windows = [(window, window.state()) for window in (self.root, *self.top_levels(self.root))
                        if window.state() in ('normal', 'zoomed')]
        if not self.windows:
            return 'break'
        if self.root.tk.call('tk', 'windowingsystem') == 'x11':
            self.hotkey = RestoreHotkey()
        for window, _ in reversed(self.windows):
            if window is self.root:
                window.iconify()
            else:
                window.withdraw()
        if self.hotkey and self.hotkey.connection:
            self.root.after(75, self.poll)
        return 'break'

    def poll(self):
        if self.hotkey and self.hotkey.pressed():
            self.restore()
        elif self.hotkey and self.hotkey.connection:
            self.root.after(75, self.poll)

    def restore_from_taskbar(self, event):
        if event.widget is self.root and self.windows:
            self.restore()

    def restore(self, _event=None):
        if self.hotkey:
            self.hotkey.close()
            self.hotkey = None
        windows, self.windows = self.windows, []
        for window, state in windows:
            if window.winfo_exists():
                window.deiconify()
                if state == 'zoomed':
                    window.state(state)
        if self.focus and self.focus.winfo_exists():
            self.focus.winfo_toplevel().lift()
            self.focus.focus_set()
        self.focus = None
        return 'break'

    def cleanup(self, event):
        if event.widget is self.root and self.hotkey:
            self.hotkey.close()
