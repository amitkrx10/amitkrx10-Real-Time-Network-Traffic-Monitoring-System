import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import time
from collections import defaultdict, deque

import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

from scapy.all import AsyncSniffer, TCP, UDP, ICMP, IP, conf


packets_data = []
alerts_data = []
packet_rate = deque(maxlen=30)

packet_counter = 0
sniffer = None
is_running = False

ip_counter = defaultdict(int)
port_tracker = defaultdict(set)

SUSPICIOUS_PORTS = {
    21, 22, 23, 25, 135, 139, 445,
    1433, 3306, 3389, 4444, 8080
}


def is_private_or_loopback(ip):
    return (
        ip.startswith("127.") or
        ip.startswith("192.168.") or
        ip.startswith("10.") or
        ip.startswith("172.16.") or
        ip.startswith("172.17.") or
        ip.startswith("172.18.") or
        ip.startswith("172.19.") or
        ip.startswith("172.20.") or
        ip.startswith("172.21.") or
        ip.startswith("172.22.") or
        ip.startswith("172.23.") or
        ip.startswith("172.24.") or
        ip.startswith("172.25.") or
        ip.startswith("172.26.") or
        ip.startswith("172.27.") or
        ip.startswith("172.28.") or
        ip.startswith("172.29.") or
        ip.startswith("172.30.") or
        ip.startswith("172.31.")
    )


def get_readable_interfaces():
    readable = {}

    for iface in conf.ifaces.values():
        name = str(iface.name)
        desc = str(iface.description)
        text = f"{name} {desc}".lower()

        if "wan miniport" in text:
            continue
        if "bluetooth" in text:
            continue
        if "virtualbox" in text or "vmware" in text:
            continue
        if "vethernet" in text or "hyper-v" in text:
            continue
        if "pseudo" in text or "tunnel" in text:
            continue

        if "wi-fi" in text or "wifi" in text or "wireless" in text or "wlan" in text:
            readable.setdefault("Wi-Fi", name)

        elif "ethernet" in text or "realtek" in text or "intel" in text:
            readable.setdefault("Ethernet", name)

        elif "loopback" in text or "npcap" in text or "npf" in text:
            readable.setdefault("Loopback", name)

    # Force add Loopback if Scapy did not show it in conf.ifaces
    if "Loopback" not in readable:
        for iface in conf.ifaces.values():
            name = str(iface.name)
            desc = str(iface.description)
            text = f"{name} {desc}".lower()

            if "loopback" in text or "npcap" in text or "npf" in text:
                readable["Loopback"] = name
                break

    final_order = {}
    for key in ["Wi-Fi", "Ethernet", "Loopback"]:
        if key in readable:
            final_order[key] = readable[key]

    return final_order


def get_packet_info(packet):
    proto = "Others"
    src_port = "-"
    dst_port = "-"

    if TCP in packet:
        proto = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP in packet:
        proto = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif ICMP in packet:
        proto = "ICMP"

    src = packet[IP].src if IP in packet else "N/A"
    dst = packet[IP].dst if IP in packet else "N/A"

    return {
        "Time": time.strftime("%H:%M:%S"),
        "Protocol": proto,
        "Source": src,
        "SrcPort": src_port,
        "Destination": dst,
        "DstPort": dst_port,
        "Size": len(packet),
        "Alert": "Normal"
    }


def detect_alert(info):
    reasons = []

    src = info["Source"]
    dst = info["Destination"]
    dst_port = info["DstPort"]
    size = info["Size"]

    if src == "N/A" or dst == "N/A":
        return "Normal"

    if src.startswith("127.") and dst.startswith("127."):
        return "Normal"

    ip_counter[src] += 1

    if ip_counter[src] > 200:
        reasons.append("High packet rate")

    if isinstance(dst_port, int):
        if dst_port in SUSPICIOUS_PORTS:
            reasons.append(f"Suspicious port {dst_port}")

        port_tracker[src].add(dst_port)

        if len(port_tracker[src]) > 25:
            reasons.append("Possible port scan")

    if size > 1500:
        reasons.append("Large packet")

    if not is_private_or_loopback(src):
        reasons.append("External IP traffic")

    return ", ".join(reasons) if reasons else "Normal"


def capture_packet(packet):
    global packet_counter

    info = get_packet_info(packet)
    info["Alert"] = detect_alert(info)

    packets_data.append(info)
    packet_counter += 1

    if info["Alert"] != "Normal":
        alerts_data.append(info)

    if len(packets_data) > 1200:
        packets_data.pop(0)


def protocol_stats():
    stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "Others": 0}

    for pkt in packets_data[-100:]:
        stats[pkt["Protocol"]] += 1

    return stats


class MiniIDS:
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Network Traffic Analyzer - Mini IDS")
        self.root.geometry("1550x780")
        self.root.configure(bg="#111111")

        self.interface_map = get_readable_interfaces()
        self.protocol_filter = tk.StringVar(value="All")
        self.search_var = tk.StringVar()

        self.setup_theme()
        self.create_header()
        self.create_body()
        self.create_status()

        self.update_gui()

    def setup_theme(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#1f1f1f",
            foreground="white",
            fieldbackground="#1f1f1f",
            rowheight=26,
            bordercolor="#555555",
            borderwidth=1
        )

        style.configure(
            "Treeview.Heading",
            background="#8B0000",
            foreground="white",
            font=("Arial", 10, "bold")
        )

        style.map("Treeview", background=[("selected", "#444444")])

    def create_header(self):
        header = tk.Frame(self.root, bg="#111111")
        header.pack(fill=tk.X, padx=8, pady=6)

        tk.Label(header, text="Interface:", fg="white", bg="#111111",
                 font=("Arial", 10, "bold")).pack(side=tk.LEFT)

        self.interface_box = ttk.Combobox(
            header,
            width=25,
            state="readonly",
            values=list(self.interface_map.keys())
        )
        self.interface_box.pack(side=tk.LEFT, padx=5)

        if "Wi-Fi" in self.interface_map:
            self.interface_box.set("Wi-Fi")
        elif "Ethernet" in self.interface_map:
            self.interface_box.set("Ethernet")
        elif "Loopback" in self.interface_map:
            self.interface_box.set("Loopback")

        tk.Button(header, text="Refresh", command=self.refresh_interfaces,
                  bg="#333333", fg="white").pack(side=tk.LEFT, padx=4)

        tk.Button(header, text="Start", command=self.start_capture,
                  bg="#008000", fg="white", width=8).pack(side=tk.LEFT, padx=4)

        tk.Button(header, text="Stop", command=self.stop_capture,
                  bg="#B00020", fg="white", width=8).pack(side=tk.LEFT, padx=4)

        tk.Button(header, text="Clear", command=self.clear_logs,
                  bg="#444444", fg="white", width=8).pack(side=tk.LEFT, padx=4)

        tk.Label(header, text="Protocol:", fg="white", bg="#111111",
                 font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=(20, 5))

        ttk.Combobox(
            header,
            width=10,
            state="readonly",
            textvariable=self.protocol_filter,
            values=["All", "TCP", "UDP", "ICMP", "Others", "Alerts"]
        ).pack(side=tk.LEFT)

        tk.Label(header, text="Search:", fg="white", bg="#111111",
                 font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=(20, 5))

        tk.Entry(header, textvariable=self.search_var, width=22,
                 bg="#222222", fg="white", insertbackground="white").pack(side=tk.LEFT)

        tk.Button(header, text="Export Alerts CSV", command=self.export_alerts,
                  bg="#8B0000", fg="white").pack(side=tk.RIGHT, padx=5)

        tk.Button(header, text="Export All CSV", command=self.export_all,
                  bg="#8B0000", fg="white").pack(side=tk.RIGHT, padx=5)

    def create_body(self):
        body = tk.Frame(self.root, bg="#111111")
        body.pack(fill=tk.BOTH, expand=True, padx=8, pady=5)

        table_frame = tk.Frame(body, bg="#111111")
        table_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        columns = (
            "Time", "Protocol", "Source", "SrcPort",
            "Destination", "DstPort", "Size", "Alert"
        )

        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")

        widths = {
            "Time": 85,
            "Protocol": 80,
            "Source": 140,
            "SrcPort": 80,
            "Destination": 140,
            "DstPort": 80,
            "Size": 70,
            "Alert": 270
        }

        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths[col], anchor=tk.CENTER)

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.tag_configure("even", background="#1f1f1f", foreground="#00CFFF")
        self.tree.tag_configure("odd", background="#292929", foreground="#00CFFF")
        self.tree.tag_configure("alert_even", background="#8B0000", foreground="white")
        self.tree.tag_configure("alert_odd", background="#A00000", foreground="white")

        graph_frame = tk.Frame(body, bg="#111111")
        graph_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(12, 0))

        plt.style.use("dark_background")

        self.fig, (self.ax1, self.ax2) = plt.subplots(2, 1, figsize=(6.8, 6.8))
        self.fig.patch.set_facecolor("#111111")
        self.fig.tight_layout(pad=4)

        self.canvas = FigureCanvasTkAgg(self.fig, master=graph_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

    def create_status(self):
        self.status = tk.Label(
            self.root,
            text="Status: Stopped | Interface: None | Packets: 0 | Alerts: 0 | PPS: 0",
            bg="#8B0000",
            fg="white",
            anchor="w",
            font=("Arial", 10, "bold"),
            padx=8
        )
        self.status.pack(fill=tk.X, side=tk.BOTTOM)

    def refresh_interfaces(self):
        self.interface_map = get_readable_interfaces()
        self.interface_box["values"] = list(self.interface_map.keys())

        if "Wi-Fi" in self.interface_map:
            self.interface_box.set("Wi-Fi")
        elif "Ethernet" in self.interface_map:
            self.interface_box.set("Ethernet")
        elif "Loopback" in self.interface_map:
            self.interface_box.set("Loopback")
        else:
            self.interface_box.set("")

        messagebox.showinfo("Done", "Interfaces refreshed.")

    def start_capture(self):
        global sniffer, is_running, packet_counter

        if is_running:
            messagebox.showwarning("Already Running", "Capture is already running.")
            return

        display_name = self.interface_box.get()

        if not display_name:
            messagebox.showerror("Error", "No valid interface found.")
            return

        real_iface = self.interface_map.get(display_name)

        try:
            packet_counter = 0

            sniffer = AsyncSniffer(
                iface=real_iface,
                prn=capture_packet,
                store=False
            )

            sniffer.start()
            is_running = True

            messagebox.showinfo("Started", f"Capture started on {display_name}")

        except Exception as e:
            messagebox.showerror(
                "Capture Error",
                f"Could not start capture.\n\n{e}\n\n"
                f"Fix:\n"
                f"1. Run as Administrator\n"
                f"2. Install Npcap\n"
                f"3. Enable Npcap Loopback Support"
            )

    def stop_capture(self):
        global sniffer, is_running

        if not is_running:
            messagebox.showwarning("Not Running", "Capture is not running.")
            return

        try:
            if sniffer:
                sniffer.stop()

            sniffer = None
            is_running = False
            messagebox.showinfo("Stopped", "Capture stopped.")

        except Exception as e:
            messagebox.showerror("Error", str(e))

    def clear_logs(self):
        global packet_counter

        packets_data.clear()
        alerts_data.clear()
        packet_rate.clear()
        ip_counter.clear()
        port_tracker.clear()

        packet_counter = 0
        self.tree.delete(*self.tree.get_children())

    def filtered_packets(self):
        protocol = self.protocol_filter.get()
        keyword = self.search_var.get().lower().strip()

        result = []

        for pkt in packets_data:
            if protocol == "Alerts" and pkt["Alert"] == "Normal":
                continue

            if protocol not in ["All", "Alerts"] and pkt["Protocol"] != protocol:
                continue

            row_text = " ".join(str(v).lower() for v in pkt.values())

            if keyword and keyword not in row_text:
                continue

            result.append(pkt)

        return result[-400:]

    def export_all(self):
        self.export_csv(packets_data, "all_packets.csv")

    def export_alerts(self):
        self.export_csv(alerts_data, "alerts.csv")

    def export_csv(self, data, default_name):
        if not data:
            messagebox.showwarning("No Data", "No data available to export.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[("CSV Files", "*.csv")]
        )

        if path:
            pd.DataFrame(data).to_csv(path, index=False)
            messagebox.showinfo("Success", "CSV exported successfully.")

    def update_gui(self):
        global packet_counter

        self.tree.delete(*self.tree.get_children())

        shown_packets = self.filtered_packets()

        for index, pkt in enumerate(shown_packets):
            if pkt["Alert"] != "Normal":
                tag = "alert_even" if index % 2 == 0 else "alert_odd"
            else:
                tag = "even" if index % 2 == 0 else "odd"

            self.tree.insert(
                "",
                tk.END,
                values=(
                    pkt["Time"],
                    pkt["Protocol"],
                    pkt["Source"],
                    pkt["SrcPort"],
                    pkt["Destination"],
                    pkt["DstPort"],
                    pkt["Size"],
                    pkt["Alert"]
                ),
                tags=(tag,)
            )

        pps = packet_counter
        packet_counter = 0
        packet_rate.append(pps)

        self.update_graphs()

        selected_interface = self.interface_box.get() or "None"

        self.status.config(
            text=(
                f"Status: {'Running' if is_running else 'Stopped'} | "
                f"Interface: {selected_interface} | "
                f"Packets: {len(packets_data)} | "
                f"Alerts: {len(alerts_data)} | "
                f"PPS: {pps}"
            )
        )

        self.root.after(1000, self.update_gui)

    def update_graphs(self):
        stats = protocol_stats()

        labels = list(stats.keys())
        values = list(stats.values())
        colors = ["#4FC3F7", "#81C784", "#FFB74D", "#BA68C8"]

        self.ax1.clear()
        self.ax1.bar(labels, values, color=colors)
        self.ax1.set_title("Protocol Distribution - Last 100 Packets", color="white")
        self.ax1.set_facecolor("#181818")
        self.ax1.tick_params(colors="white")
        self.ax1.grid(axis="y", alpha=0.25)

        for spine in self.ax1.spines.values():
            spine.set_color("#888888")

        self.ax2.clear()

        x_values = list(range(len(packet_rate)))
        y_values = list(packet_rate)

        self.ax2.plot(x_values, y_values, marker="o", linewidth=2, color="#00E676")
        self.ax2.fill_between(x_values, y_values, alpha=0.25, color="#00E676")

        self.ax2.set_title("Packets Per Second", color="white")
        self.ax2.set_xlabel("Last 30 Seconds", color="white")
        self.ax2.set_ylabel("Packets", color="white")
        self.ax2.set_facecolor("#181818")
        self.ax2.tick_params(colors="white")
        self.ax2.grid(alpha=0.25)

        for spine in self.ax2.spines.values():
            spine.set_color("#888888")

        self.canvas.draw()


if __name__ == "__main__":
    root = tk.Tk()
    app = MiniIDS(root)

    def close_app():
        global sniffer, is_running

        try:
            if sniffer and is_running:
                sniffer.stop()
        except Exception:
            pass

        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close_app)
    root.mainloop()