import asyncio, time, psutil, subprocess, os, json, threading
import discord
from discord import app_commands
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "YOUR_BOT_TOKEN"
GUILD_ID = 123456789012345678
CHANNEL_ID = 123456789012345678
INTERFACE = "eth0"
INTERVAL = 1.0
BASELINE_SIZE = 300
ROLLBACK_AFTER = 600
METRICS_PORT = 9109
STATE_FILE = "/var/lib/ddosguard/state.json"

intents = discord.Intents.default()
client = discord.Client(intents=intents)
tree = app_commands.CommandTree(client)

baseline = []
previous = None
mitigation_until = 0
metrics = {"gbps": 0, "pps": 0, "alerts": 0, "udp": 0, "syn": 0, "icmp": 0}

def run(cmd):
    subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def net_stats():
    s = psutil.net_io_counters(pernic=True)[INTERFACE]
    return s.bytes_recv, s.packets_recv, time.time()

def proto_counters():
    out = subprocess.getoutput("nft list counters inet ddosguard 2>/dev/null")
    u = s = i = 0
    for line in out.splitlines():
        if "udp" in line: u += 1
        if "syn" in line: s += 1
        if "icmp" in line: i += 1
    return u, s, i

def save_state():
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump(baseline, f)

def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            baseline.extend(json.load(f))

def limits():
    if not baseline:
        return 1.0, 200000
    avg_bw = sum(x[0] for x in baseline) / len(baseline)
    avg_pps = sum(x[1] for x in baseline) / len(baseline)
    return avg_bw * 3, avg_pps * 3

def nft_base():
    run("nft delete table inet ddosguard || true")
    run("nft add table inet ddosguard")
    run("nft add chain inet ddosguard input '{ type filter hook input priority 0; }'")
    run(f"nft add rule inet ddosguard input iif {INTERFACE} ct state established,related accept")

def mitigate_udp(pps):
    nft_base()
    run(f"nft add rule inet ddosguard input iif {INTERFACE} udp limit rate {pps}/second accept")
    run(f"nft add rule inet ddosguard input iif {INTERFACE} udp drop")

def mitigate_syn(pps):
    nft_base()
    run(f"nft add rule inet ddosguard input iif {INTERFACE} tcp flags syn limit rate {pps}/second accept")
    run(f"nft add rule inet ddosguard input iif {INTERFACE} tcp flags syn drop")

def mitigate_icmp(pps):
    nft_base()
    run(f"nft add rule inet ddosguard input iif {INTERFACE} icmp limit rate {pps}/second accept")
    run(f"nft add rule inet ddosguard input iif {INTERFACE} icmp drop")

def mitigate_bw(mbps):
    run(f"tc qdisc replace dev {INTERFACE} root tbf rate {mbps}mbit burst 64kbit latency 400ms")

def clear_all():
    run("nft delete table inet ddosguard || true")
    run(f"tc qdisc del dev {INTERFACE} root || true")

def classify(bw, pps, bw_lim, pps_lim, u, s, i):
    if bw > bw_lim and pps > pps_lim:
        return "Mixed Flood"
    if s > u and s > i:
        return "TCP SYN Flood"
    if u > s and u > i:
        return "UDP Flood"
    if i > u and i > s:
        return "ICMP Flood"
    if bw > bw_lim:
        return "Volumetric Flood"
    if pps > pps_lim:
        return "Packet Flood"
    return None

async def rollback_task():
    global mitigation_until
    while True:
        if mitigation_until and time.time() > mitigation_until:
            clear_all()
            mitigation_until = 0
        await asyncio.sleep(5)

async def monitor_task():
    global previous, mitigation_until
    await client.wait_until_ready()
    ch = client.get_channel(CHANNEL_ID)
    while True:
        b, p, t = net_stats()
        if previous:
            db = b - previous[0]
            dp = p - previous[1]
            dt = t - previous[2]
            gbps = (db * 8) / dt / 1e9
            pps = dp / dt
            metrics["gbps"] = gbps
            metrics["pps"] = pps
            baseline.append((gbps, pps))
            if len(baseline) > BASELINE_SIZE:
                baseline.pop(0)
            bw_lim, pps_lim = limits()
            u, s, i = proto_counters()
            metrics["udp"], metrics["syn"], metrics["icmp"] = u, s, i
            flood = classify(gbps, pps, bw_lim, pps_lim, u, s, i)
            if flood:
                metrics["alerts"] += 1
                if not mitigation_until:
                    if flood == "UDP Flood": mitigate_udp(int(pps_lim))
                    elif flood == "TCP SYN Flood": mitigate_syn(int(pps_lim))
                    elif flood == "ICMP Flood": mitigate_icmp(int(pps_lim))
                    else: mitigate_bw(int(bw_lim * 1000))
                    mitigation_until = time.time() + ROLLBACK_AFTER
                embed = discord.Embed(title="🚨 VPN Flood Detected", color=0xD32F2F)
                embed.add_field(name="Type", value=flood, inline=False)
                embed.add_field(name="Bandwidth", value=f"{gbps:.2f} Gbps", inline=True)
                embed.add_field(name="Packets", value=f"{int(pps):,} PPS", inline=True)
                embed.add_field(name="UDP Counters", value=u, inline=True)
                embed.add_field(name="TCP SYN Counters", value=s, inline=True)
                embed.add_field(name="ICMP Counters", value=i, inline=True)
                embed.add_field(name="Mitigation", value="Active", inline=False)
                await ch.send(embed=embed)
        previous = (b, p, t)
        await asyncio.sleep(INTERVAL)

class MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(
            f"ddosguard_gbps {metrics['gbps']}\n"
            f"ddosguard_pps {metrics['pps']}\n"
            f"ddosguard_alerts {metrics['alerts']}\n"
            f"ddosguard_udp {metrics['udp']}\n"
            f"ddosguard_syn {metrics['syn']}\n"
            f"ddosguard_icmp {metrics['icmp']}\n".encode()
        )

def start_metrics_server():
    HTTPServer(("", METRICS_PORT), MetricsHandler).serve_forever()

@tree.command(name="status")
@app_commands.checks.has_permissions(administrator=True)
async def status_cmd(interaction: discord.Interaction):
    if interaction.channel_id != CHANNEL_ID:
        await interaction.response.send_message("Invalid channel", ephemeral=True)
        return
    await interaction.response.send_message(
        f"Bandwidth: {metrics['gbps']:.2f} Gbps\n"
        f"PPS: {int(metrics['pps'])}\n"
        f"Mitigation: {'ON' if mitigation_until else 'OFF'}\n"
        f"UDP Counters: {metrics['udp']}\n"
        f"TCP SYN Counters: {metrics['syn']}\n"
        f"ICMP Counters: {metrics['icmp']}"
    )

@tree.command(name="clear")
@app_commands.checks.has_permissions(administrator=True)
async def clear_cmd(interaction: discord.Interaction):
    if interaction.channel_id != CHANNEL_ID:
        await interaction.response.send_message("Invalid channel", ephemeral=True)
        return
    clear_all()
    await interaction.response.send_message("Mitigation cleared")

@client.event
async def on_ready():
    load_state()
    await tree.sync(guild=discord.Object(id=GUILD_ID))
    client.loop.create_task(monitor_task())
    client.loop.create_task(rollback_task())
    threading.Thread(target=start_metrics_server, daemon=True).start()
    print(f"ddosguard online as {client.user}")

client.run(TOKEN)
