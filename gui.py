
import base64
import binascii
import secrets
import tkinter as tk
from tkinter import ttk

from AES import AES
from DES import DES


# =============================================================================
# Core logic (GUI-independent for easy unit testing)
# =============================================================================
def parse_key(key_str: str, key_format: str) -> bytes:
    """Turn the key typed by the user into bytes.

    key_format: "Text" (UTF-8 bytes of the string) or "Hex" (e.g. 0011aabb...).
    """
    if key_format == "Hex":
        clean_hex = "".join(key_str.split())
        try:
            return bytes.fromhex(clean_hex)
        except ValueError as exc:
            raise ValueError("The key is not valid hexadecimal.") from exc
    return key_str.encode("utf-8")


def build_cipher(algorithm: str, key: bytes):
    """Create a DES or AES object, validating the key length first."""
    if algorithm == "DES":
        if len(key) != 8:
            raise ValueError(f"DES needs a key of exactly 8 bytes (yours is {len(key)}).")
        return DES(key)

    if algorithm == "AES":
        if len(key) not in (16, 24, 32):
            raise ValueError(f"AES needs a key of 16, 24, or 32 bytes (yours is {len(key)}).")
        return AES(key)

    raise ValueError(f"Unsupported algorithm: {algorithm}")


def encode_output(data: bytes, fmt: str) -> str:
    """Bytes -> printable string (Hex or Base64)."""
    if fmt == "Hex":
        return data.hex()
    if fmt == "Base64":
        return base64.b64encode(data).decode("ascii")
    raise ValueError(f"Unsupported output format: {fmt}")


def decode_input(text: str, fmt: str) -> bytes:
    """Printable string (Hex or Base64) -> bytes. Whitespace is ignored."""
    clean = "".join(text.split())
    try:
        if fmt == "Hex":
            return bytes.fromhex(clean)
        if fmt == "Base64":
            return base64.b64decode(clean, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(
            f"The ciphertext is not valid {fmt}. Check the 'Ciphertext format' setting."
        ) from exc
    raise ValueError(f"Unsupported input format: {fmt}")


def encrypt_text(algorithm: str, mode: str, key: bytes, text: str, fmt: str) -> str:
    """Encrypt a text message and return the ciphertext as Hex/Base64."""
    cipher = build_cipher(algorithm, key)
    encrypted = cipher.encrypt(text.encode("utf-8"), mode=mode)
    return encode_output(encrypted, fmt)


def decrypt_text(algorithm: str, mode: str, key: bytes, text: str, fmt: str) -> str:
    """Decrypt Hex/Base64 ciphertext and return the original text."""
    cipher = build_cipher(algorithm, key)
    data = decode_input(text, fmt)
    mode = mode.upper()
    block = cipher.block_size
    stream_mode = mode in ("CFB", "OFB")
    min_len = 2 * block if mode == "CBC" else block + 1 if stream_mode else block

    if len(data) < min_len or (not stream_mode and len(data) % block != 0):
        raise ValueError("Ciphertext has an invalid length for this algorithm/mode.")

    try:
        return cipher.decrypt(data, mode=mode).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            "Decryption failed: wrong key, wrong mode/algorithm, or corrupted ciphertext."
        ) from exc


# =============================================================================
# GUI
# =============================================================================
class CipherApp(tk.Tk):
    """Main application window."""

    KEY_SPECS = {
        "DES": {"64-bit (8 bytes)": 8},
        "AES": {
            "128-bit (16 bytes)": 16,
            "192-bit (24 bytes)": 24,
            "256-bit (32 bytes)": 32,
        },
    }

    def __init__(self):
        super().__init__()
        self.title("AES / DES Encryption Tool")
        self.geometry("740x680")
        self.minsize(620, 580)

        # Tk variables bound to widgets
        self.algo = tk.StringVar(value="AES")
        self.mode = tk.StringVar(value="CBC")
        self.key_format = tk.StringVar(value="Text")
        self.key_size = tk.StringVar(value="128-bit (16 bytes)")
        self.out_format = tk.StringVar(value="Base64")
        self.key_var = tk.StringVar()
        self.show_key = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="Ready.")

        # Trace variable changes for live validation and warnings
        self.key_var.trace_add("write", lambda *_: self._update_key_status())
        self.key_format.trace_add("write", lambda *_: self._update_key_status())
        self.mode.trace_add("write", lambda *_: self._update_mode_warning())

        self._build_widgets()
        self._bind_shortcuts()
        self._on_algo_change()
        self._update_mode_warning()

    # ---- Layout ------------------------------------------------------------
    def _build_widgets(self):
        pad = {"padx": 10, "pady": 5}

        # --- Settings ---
        settings = ttk.LabelFrame(self, text="Settings")
        settings.pack(fill="x", **pad)

        ttk.Label(settings, text="Algorithm:").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        algo_box = ttk.Combobox(
            settings, textvariable=self.algo, values=["AES", "DES"], state="readonly", width=8
        )
        algo_box.grid(row=0, column=1, sticky="w")
        algo_box.bind("<<ComboboxSelected>>", lambda _: self._on_algo_change())

        ttk.Label(settings, text="Mode:").grid(row=0, column=2, sticky="w", padx=(16, 6))
        ttk.Combobox(
            settings, textvariable=self.mode, values=["CBC", "CFB", "OFB", "ECB"],
            state="readonly", width=6
        ).grid(row=0, column=3, sticky="w")

        ttk.Label(settings, text="Ciphertext format:").grid(row=0, column=4, sticky="w", padx=(16, 6))
        ttk.Combobox(
            settings,
            textvariable=self.out_format,
            values=["Base64", "Hex"],
            state="readonly",
            width=8,
        ).grid(row=0, column=5, sticky="w")

        self.mode_warning = ttk.Label(settings, text="", foreground="#b45309")
        self.mode_warning.grid(row=1, column=0, columnspan=6, sticky="w", padx=6, pady=(0, 4))

        # --- Key ---
        keyf = ttk.LabelFrame(self, text="Key")
        keyf.pack(fill="x", **pad)
        keyf.columnconfigure(1, weight=1)

        ttk.Label(keyf, text="Key:").grid(row=0, column=0, sticky="w", padx=6, pady=4)
        self.key_entry = ttk.Entry(keyf, textvariable=self.key_var, show="•", font=("Consolas", 10))
        self.key_entry.grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Checkbutton(
            keyf, text="Show", variable=self.show_key, command=self._toggle_key_visibility
        ).grid(row=0, column=2, padx=6)

        ttk.Label(keyf, text="Key format:").grid(row=1, column=0, sticky="w", padx=6, pady=4)
        fmt_frame = ttk.Frame(keyf)
        fmt_frame.grid(row=1, column=1, sticky="w")
        ttk.Radiobutton(fmt_frame, text="Text (UTF-8)", value="Text", variable=self.key_format).pack(
            side="left"
        )
        ttk.Radiobutton(fmt_frame, text="Hex", value="Hex", variable=self.key_format).pack(
            side="left", padx=10
        )

        ttk.Label(keyf, text="Key size:").grid(row=2, column=0, sticky="w", padx=6, pady=4)
        row2 = ttk.Frame(keyf)
        row2.grid(row=2, column=1, columnspan=2, sticky="w")
        self.size_box = ttk.Combobox(row2, textvariable=self.key_size, state="readonly", width=20)
        self.size_box.pack(side="left")
        ttk.Button(row2, text="Generate random key", command=self.generate_key).pack(
            side="left", padx=10
        )

        # Live byte counter & hints
        info_row = ttk.Frame(keyf)
        info_row.grid(row=3, column=0, columnspan=3, sticky="ew", padx=6, pady=(2, 4))
        self.key_info = ttk.Label(info_row, text="", foreground="#555555")
        self.key_info.pack(side="left")
        self.key_counter = ttk.Label(info_row, text="", font=("TkDefaultFont", 9, "bold"))
        self.key_counter.pack(side="right")

        # --- Input ---
        inf = ttk.LabelFrame(self, text="Input (plain text to encrypt, or ciphertext to decrypt)")
        inf.pack(fill="both", expand=True, **pad)
        self.input_text = self._make_text(inf)

        # --- Action Buttons ---
        btns = ttk.Frame(self)
        btns.pack(fill="x", **pad)
        ttk.Button(btns, text="🔒 Encrypt", command=self.encrypt).pack(side="left", padx=4)
        ttk.Button(btns, text="🔓 Decrypt", command=self.decrypt).pack(side="left", padx=4)
        ttk.Button(btns, text="⇅ Output → Input", command=self.swap).pack(side="left", padx=16)
        ttk.Button(btns, text="Copy output", command=self.copy_output).pack(side="left", padx=4)
        ttk.Button(btns, text="Clear all", command=self.clear_all).pack(side="right", padx=4)

        # --- Output ---
        outf = ttk.LabelFrame(self, text="Output")
        outf.pack(fill="both", expand=True, **pad)
        self.output_text = self._make_text(outf, readonly=True)

        # --- Status Bar ---
        self.status_label = ttk.Label(
            self, textvariable=self.status, relief="sunken", anchor="w", padding=(6, 3)
        )
        self.status_label.pack(fill="x", side="bottom")

    def _make_text(self, parent, readonly: bool = False) -> tk.Text:
        """Create a scrollable multi-line text box with a right-click menu."""
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, padx=4, pady=4)

        box = tk.Text(frame, height=6, wrap="word", font=("Consolas", 10), undo=not readonly)
        scroll = ttk.Scrollbar(frame, command=box.yview)
        box.configure(yscrollcommand=scroll.set)

        scroll.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)

        self._attach_context_menu(box, readonly=readonly)

        if readonly:
            box.configure(state="disabled", background="#f4f4f4")
        return box

    def _attach_context_menu(self, widget: tk.Text, readonly: bool):
        """Add standard right-click Cut/Copy/Paste/Select All menu."""
        menu = tk.Menu(widget, tearoff=0)
        if not readonly:
            menu.add_command(label="Cut", command=lambda: widget.event_generate("<<Cut>>"))
        menu.add_command(label="Copy", command=lambda: widget.event_generate("<<Copy>>"))
        if not readonly:
            menu.add_command(label="Paste", command=lambda: widget.event_generate("<<Paste>>"))
        menu.add_separator()
        menu.add_command(label="Select All", command=lambda: widget.tag_add("sel", "1.0", "end"))

        widget.bind("<Button-3>", lambda e: menu.tk_popup(e.x_root, e.y_root))

    def _bind_shortcuts(self):
        self.bind("<Control-Return>", lambda _: self.encrypt())
        self.bind("<Control-Shift-Return>", lambda _: self.decrypt())

    # ---- Helpers & Live Updates --------------------------------------------
    def _on_algo_change(self):
        """Refresh key-size choices and hint text when the algorithm changes."""
        algo = self.algo.get()
        sizes = list(self.KEY_SPECS[algo].keys())
        self.size_box.configure(values=sizes)
        self.key_size.set(sizes[0])

        if algo == "DES":
            self.key_info.configure(text="DES requires 8 bytes (8 ASCII chars or 16 hex digits).")
        else:
            self.key_info.configure(
                text="AES requires 16, 24, or 32 bytes (32, 48, or 64 hex digits)."
            )
        self._update_key_status()

    def _update_mode_warning(self):
        mode = self.mode.get()
        if mode == "ECB":
            text = "Note: ECB is deterministic and reveals data patterns. Prefer CBC/CFB/OFB."
        elif mode in ("CFB", "OFB"):
            text = "Note: CFB/OFB need no padding but provide no integrity; prefer AES-GCM."
        else:
            text = ""
        self.mode_warning.configure(text=text)

    def _update_key_status(self):
        """Show live byte length and validity of the current key."""
        algo = self.algo.get()
        valid_lengths = set(self.KEY_SPECS[algo].values())
        raw = self.key_var.get()

        if not raw:
            self.key_counter.configure(text="0 bytes", foreground="#666666")
            return

        try:
            key_bytes = parse_key(raw, self.key_format.get())
            length = len(key_bytes)
            if length in valid_lengths:
                self.key_counter.configure(text=f"✓ {length} bytes (valid)", foreground="#15803d")
            else:
                expected = "/".join(str(x) for x in sorted(valid_lengths))
                self.key_counter.configure(
                    text=f"✗ {length} bytes (need {expected})", foreground="#b91c1c"
                )
        except ValueError:
            self.key_counter.configure(text="✗ Invalid hex", foreground="#b91c1c")

    def _toggle_key_visibility(self):
        self.key_entry.configure(show="" if self.show_key.get() else "•")

    def _set_status(self, message: str, is_error: bool = False):
        self.status.set(message)
        self.status_label.configure(foreground="#b91c1c" if is_error else "#111111")

    def _set_output(self, text: str):
        self.output_text.configure(state="normal")
        self.output_text.delete("1.0", "end")
        self.output_text.insert("1.0", text)
        self.output_text.configure(state="disabled")

    def _get_key(self) -> bytes:
        key = parse_key(self.key_var.get(), self.key_format.get())
        if not key:
            raise ValueError("Please enter a key.")
        return key

    def _run(self, action, label: str, allow_whitespace: bool = False):
        """Run encrypt/decrypt and update output + status bar."""
        try:
            text = self.input_text.get("1.0", "end-1c")
            if (not text) if allow_whitespace else (not text.strip()):
                raise ValueError("The input box is empty.")

            result = action(
                self.algo.get(),
                self.mode.get(),
                self._get_key(),
                text,
                self.out_format.get(),
            )
            self._set_output(result)
            self._set_status(f"{label} successful ({self.algo.get()}-{self.mode.get()}).")
        except ValueError as err:
            self._set_output("")
            self._set_status(f"Error: {err}", is_error=True)
        except Exception as err:
            self._set_output("")
            self._set_status(f"Unexpected error: {err}", is_error=True)

    # ---- Button Handlers ---------------------------------------------------
    def encrypt(self):
        self._run(encrypt_text, "Encryption", allow_whitespace=True)

    def decrypt(self):
        self._run(decrypt_text, "Decryption", allow_whitespace=False)

    def generate_key(self):
        """Fill the key field with a cryptographically random hex key."""
        algo = self.algo.get()
        n_bytes = self.KEY_SPECS[algo][self.key_size.get()]
        self.key_format.set("Hex")
        self.key_var.set(secrets.token_hex(n_bytes))
        self.show_key.set(True)
        self._toggle_key_visibility()
        self._set_status(
            f"Generated random {n_bytes * 8}-bit hex key. Save it—you need it to decrypt!"
        )

    def swap(self):
        """Move the output into the input box (handy for testing decryption)."""
        out = self.output_text.get("1.0", "end-1c")
        if out:
            self.input_text.delete("1.0", "end")
            self.input_text.insert("1.0", out)
            self._set_output("")
            self._set_status("Output moved to input.")

    def copy_output(self):
        out = self.output_text.get("1.0", "end-1c")
        if out:
            self.clipboard_clear()
            self.clipboard_append(out)
            self._set_status("Output copied to clipboard.")

    def clear_all(self):
        self.input_text.delete("1.0", "end")
        self._set_output("")
        self._set_status("Cleared.")


if __name__ == "__main__":
    CipherApp().mainloop()