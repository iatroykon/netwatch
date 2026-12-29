import logging
import sys
import threading

from flask import Flask, render_template
from scapy.all import conf, sniff

import detectors

app = Flask(__name__, template_folder=".")
lock = threading.Lock()


@app.route("/")
def index():
    with lock:
        return render_template(
            "index.html",
            alerts=detectors.alerts[::-1][:50],
            protocols=detectors.protocols.most_common(),
            top_ips=detectors.top_ips.most_common(5),
        )


def on_packet(packet):
    with lock:
        detectors.handle_packet(packet)


def main():
    interface = sys.argv[1] if len(sys.argv) > 1 else conf.iface

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    web = threading.Thread(target=app.run, kwargs={"port": 5000}, daemon=True)
    web.start()

    print(f"Watching {interface}", flush=True)
    print("Dashboard: http://127.0.0.1:5000", flush=True)
    sniff(iface=interface, prn=on_packet, store=False)


if __name__ == "__main__":
    main()
