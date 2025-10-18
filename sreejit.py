# ieee_special_detector.py
import threading
import time
import struct
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# ---------- IEEE detection helpers ----------

def clean_input(s: str):
    s = s.strip()
    # If it looks like hex: starts with 0x or only hex digits and length fits
    if s.lower().startswith('0x'):
        return ('hex', s[2:])
    # if only hex chars and length even and <=16 -> treat as hex
    hexchars = set('0123456789abcdefABCDEF')
    nostrs = s.replace(' ', '')
    if len(nostrs) in (8, 16) and all(c in hexchars for c in nostrs):
        return ('hex', nostrs)
    # otherwise assume binary: keep only 0/1
    binchars = ''.join(ch for ch in s if ch in '01')
    return ('bin', binchars)

def bits_from_hex(hexstr: str, bitlen: int):
    # pad hex to appropriate length
    needed_hex_len = bitlen // 4
    hexstr = hexstr.strip()
    hexstr = hexstr.rjust(needed_hex_len, '0')
    try:
        val = int(hexstr, 16)
    except ValueError:
        raise ValueError("Invalid hex input.")
    b = format(val, '0{}b'.format(bitlen))
    return b

def normalize_bin_str(b: str, bitlen: int):
    b = b.replace(' ', '')
    if len(b) > bitlen:
        # if user supplied longer bitstring, allow last bits? better: reject
        raise ValueError(f"Binary input longer than {bitlen} bits.")
    return b.rjust(bitlen, '0')

def parse_ieee(bits: str, bitlen: int):
    """
    bits: string of exactly bitlen characters '0' or '1'
    returns dict with details
    """
    if len(bits) != bitlen:
        raise ValueError("Internal error: bits length mismatch.")

    if bitlen == 32:
        exp_bits = 8
        frac_bits = 23
        bias = 127
    elif bitlen == 64:
        exp_bits = 11
        frac_bits = 52
        bias = 1023
    else:
        raise ValueError("Only 32 or 64 supported.")

    sign = int(bits[0], 2)
    exp = bits[1:1+exp_bits]
    frac = bits[1+exp_bits:]
    exp_int = int(exp, 2)
    frac_int = int(frac, 2)

    all_ones_exp = (exp_int == (1 << exp_bits) - 1)
    all_zero_exp = (exp_int == 0)
    frac_is_zero = (frac_int == 0)

    if all_ones_exp:
        if frac_is_zero:
            kind = 'Infinity'
        else:
            kind = 'NaN'
            # try to detect quiet vs signaling (convention: MSB of fraction is qNaN)
            # For single: MSB of frac is bit (frac_bits-1) (i.e., leftmost of frac string)
            is_quiet = (frac[0] == '1')
            subkind = 'Quiet NaN' if is_quiet else 'Signaling NaN'
    elif all_zero_exp:
        if frac_is_zero:
            kind = 'Zero'
        else:
            kind = 'Subnormal'
    else:
        kind = 'Normal'

    # unbiased exponent (for Normal)
    unbiased = None
    if kind == 'Normal':
        unbiased = exp_int - bias
    elif kind == 'Subnormal':
        unbiased = 1 - bias  # by standard
    else:
        unbiased = None

    # Try converting to Python float using struct
    float_value = None
    hex_repr = None
    try:
        ival = int(bits, 2)
        if bitlen == 32:
            bts = ival.to_bytes(4, 'big')
            float_value = struct.unpack('>f', bts)[0]
            hex_repr = format(ival, '08X')
        else:
            bts = ival.to_bytes(8, 'big')
            float_value = struct.unpack('>d', bts)[0]
            hex_repr = format(ival, '016X')
    except Exception:
        float_value = None

    res = {
        'bitlen': bitlen,
        'sign_bit': sign,
        'exponent_bits': exp,
        'exponent_int': exp_int,
        'frac_bits': frac,
        'frac_int': frac_int,
        'bias': bias,
        'unbiased_exponent': unbiased,
        'kind': kind,
        'subkind': subkind if 'subkind' in locals() else None,
        'float_value': float_value,
        'hex': hex_repr
    }
    return res

# ---------- GUI and threading ----------

class DetectorGUI:
    def __init__(self, root):
        self.root = root
        root.title("IEEE-754 Special Case Detector")
        root.geometry("760x540")
        root.minsize(700, 480)

        # top frame for input
        frm_top = ttk.Frame(root, padding=10)
        frm_top.pack(fill='x')

        lbl = ttk.Label(frm_top, text="Enter bit pattern or hex (spaces allowed). Examples:\n"
                                      "Binary: 0 10000000 00000000000000000000000  (32-bit)\n"
                                      "Hex: 0x3F800000 or 3F800000",
                        justify='left')
        lbl.pack(anchor='w')

        entry_frame = ttk.Frame(frm_top)
        entry_frame.pack(fill='x', pady=6)

        self.input_var = tk.StringVar()
        self.entry = ttk.Entry(entry_frame, textvariable=self.input_var)
        self.entry.pack(side='left', fill='x', expand=True)
        self.entry.bind('<Return>', lambda e: self.on_analyze())

        self.format_var = tk.StringVar(value='32')
        rb32 = ttk.Radiobutton(entry_frame, text='32-bit (single)', variable=self.format_var, value='32')
        rb64 = ttk.Radiobutton(entry_frame, text='64-bit (double)', variable=self.format_var, value='64')
        rb32.pack(side='left', padx=6)
        rb64.pack(side='left')

        self.btn = ttk.Button(entry_frame, text="Analyze", command=self.on_analyze)
        self.btn.pack(side='left', padx=8)

        # status and timestamp
        status_frame = ttk.Frame(root, padding=(10,0,10,0))
        status_frame.pack(fill='x')
        self.status_label = ttk.Label(status_frame, text="Ready")
        self.status_label.pack(side='left')
        self.time_label = ttk.Label(status_frame, text="")
        self.time_label.pack(side='right')

        # results area
        main_frame = ttk.Frame(root, padding=10)
        main_frame.pack(fill='both', expand=True)

        left = ttk.Frame(main_frame)
        left.pack(side='left', fill='both', expand=True)

        right = ttk.Frame(main_frame, width=320)
        right.pack(side='right', fill='y')

        # Detailed info (left)
        det_label = ttk.Label(left, text="Detection Details:")
        det_label.pack(anchor='w')
        self.details = scrolledtext.ScrolledText(left, height=20, wrap='word')
        self.details.pack(fill='both', expand=True, pady=(4,0))

        # Color box / result (right)
        result_box = ttk.LabelFrame(right, text="Result", padding=8)
        result_box.pack(fill='both', expand=True, pady=(0,8))
        self.result_canvas = tk.Canvas(result_box, width=280, height=120)
        self.result_canvas.pack()
        self.result_text = self.result_canvas.create_text(140, 60, text="No analysis yet", font=('Helvetica', 14, 'bold'))

        # Meta controls
        btn_frame = ttk.Frame(right)
        btn_frame.pack(fill='x', pady=(10,0))
        self.copy_btn = ttk.Button(btn_frame, text="Copy Details", command=self.copy_details)
        self.copy_btn.pack(fill='x', pady=4)
        self.clear_btn = ttk.Button(btn_frame, text="Clear", command=self.clear_all)
        self.clear_btn.pack(fill='x', pady=4)

        # small legend
        legend = ttk.Label(right, text="Legend:\nRed = NaN\nOrange = Infinity\nBlue = Zero\nPurple = Subnormal\nGreen = Normal")
        legend.pack(pady=(10,0))

        # threading control
        self.worker = None
        self._stop = False

    def set_status(self, text):
        def _u():
            self.status_label.config(text=text)
        self.root.after(0, _u)

    def set_time(self, txt):
        self.root.after(0, lambda: self.time_label.config(text=txt))

    def update_result_canvas(self, color, text):
        def _u():
            self.result_canvas.delete("all")
            self.result_canvas.create_rectangle(4,4,276,116, fill=color, outline='black')
            self.result_canvas.create_text(140, 42, text=text, font=('Helvetica', 14, 'bold'))
        self.root.after(0, _u)

    def update_details(self, content):
        def _u():
            self.details.delete('1.0', tk.END)
            self.details.insert(tk.END, content)
            self.details.see('1.0')
        self.root.after(0, _u)

    def copy_details(self):
        txt = self.details.get('1.0', tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(txt)
        self.set_status("Details copied to clipboard")

    def clear_all(self):
        self.input_var.set('')
        self.update_details('')
        self.update_result_canvas('white', 'No analysis yet')
        self.set_status("Cleared")
        self.set_time('')

    def on_analyze(self):
        # disable button momentarily
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Please wait", "Analysis already running.")
            return
        s = self.input_var.get()
        fmt = int(self.format_var.get())
        self.worker = threading.Thread(target=self._analyze_worker, args=(s, fmt), daemon=True)
        self.worker.start()

    def _analyze_worker(self, user_input: str, bitlen: int):
        start_ts = time.time()
        self.set_status("Parsing input...")
        # small animation timestamp
        for i in range(3):
            if i == 0: self.set_time("Processing ·")
            elif i == 1: self.set_time("Processing ··")
            else: self.set_time("Processing ···")
            time.sleep(0.12)  # tiny UI-friendly delay

        try:
            typ, payload = clean_input(user_input)
            if typ == 'hex':
                bits = bits_from_hex(payload, bitlen)
            else:
                bits = normalize_bin_str(payload, bitlen)
            # simulate a short processing delay (useful to show threading)
            time.sleep(0.08)
            parsed = parse_ieee(bits, bitlen)
        except Exception as e:
            self.set_status("Error")
            self.update_details(f"Error parsing input:\n{str(e)}")
            self.update_result_canvas('white', 'Error')
            self.set_time(time.strftime("%Y-%m-%d %H:%M:%S"))
            return

        # Build detail text
        lines = []
        lines.append(f"Input (cleaned): {bits}")
        lines.append(f"Format: {bitlen}-bit IEEE-754")
        lines.append(f"Sign bit: {parsed['sign_bit']} ({'+' if parsed['sign_bit']==0 else '-'})")
        lines.append(f"Exponent bits: {parsed['exponent_bits']}  (int={parsed['exponent_int']})")
        lines.append(f"Fraction/Mantissa bits: {parsed['frac_bits']}  (int={parsed['frac_int']})")
        lines.append(f"Bias: {parsed['bias']}")
        if parsed['unbiased_exponent'] is not None:
            lines.append(f"Unbiased exponent: {parsed['unbiased_exponent']}")
        lines.append(f"Classification: {parsed['kind']}" + (f" ({parsed['subkind']})" if parsed['subkind'] else ""))
        lines.append(f"Hex representation: 0x{parsed['hex']}" if parsed['hex'] else "Hex representation: N/A")
        lines.append(f"Interpreted Python float: {parsed['float_value']!r}")
        lines.append("")
        lines.append("Notes:")
        lines.append("- NaN: exponent all 1s and mantissa != 0")
        lines.append("- Infinity: exponent all 1s and mantissa == 0")
        lines.append("- Zero: exponent all 0s and mantissa == 0 (sign chooses +/- zero)")
        lines.append("- Subnormal: exponent all 0s and mantissa != 0")
        detail_text = '\n'.join(lines)

        # choose color
        kind = parsed['kind']
        if kind == 'NaN':
            color = '#E53935'  # red
            displayed = 'NaN'
        elif kind == 'Infinity':
            color = '#FB8C00'  # orange
            displayed = '+∞' if parsed['sign_bit']==0 else '-∞'
        elif kind == 'Zero':
            color = '#42A5F5'  # blue
            displayed = '+0' if parsed['sign_bit']==0 else '-0'
        elif kind == 'Subnormal':
            color = '#7E57C2'  # purple
            displayed = 'Subnormal'
        else:
            color = '#43A047'  # green
            displayed = 'Normal'

        # update GUI
        self.set_status("Done")
        self.update_details(detail_text)
        self.update_result_canvas(color, displayed)
        self.set_time(time.strftime("%Y-%m-%d %H:%M:%S"))
        end_ts = time.time()
        # small extra status showing processing time
        self.set_status(f"Done (took {end_ts - start_ts:.3f}s)")

def main():
    root = tk.Tk()
    style = ttk.Style()
    try:
        style.theme_use('clam')
    except Exception:
        pass
    gui = DetectorGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
