# NetWatch

A small network intrusion detection system written in Python.

It listens to the traffic on a network, looks for common attacks and shows the alerts on a simple web page.

![Dashboard](screenshot.png)

## What it detects

| Attack | What it looks like on the network | When it alerts |
|---|---|---|
| **Port scan** | One IP sends SYN packets to many ports of the same target | 15 different ports in 10 seconds |
| **SYN flood** | Lots of SYN packets to one port, often from fake IPs | 100 packets in 5 seconds |
| **ARP spoofing** | An IP address suddenly has a different MAC address | Any change |
| **Suspicious DNS** | Very long names, which can be data hidden in DNS queries | A part of the name has 50 or more characters |

The limits are at the top of `detectors.py` and are easy to change.

## How it works

```
 network traffic
       |
       v
  netwatch.py      captures packets with Scapy
       |
       v
  detectors.py     checks every packet for attacks
       |
       v
  web page         shows alerts, packet counts and top IPs
```

## Install

On Ubuntu:

```
sudo apt install python3-scapy python3-flask
```

## Run

```
sudo python3 netwatch.py
```

Then open http://127.0.0.1:5000

To choose a network interface, add its name (you can find it with `ip a`):

```
sudo python3 netwatch.py eth0
```

It needs `sudo` because capturing packets needs root.

## Try it

Keep NetWatch running and open a second terminal:

```
sudo python3 simulate.py
```

This sends a small, harmless version of every attack. It uses `192.0.2.x` addresses, which are reserved for documentation, so no real device is the target.

You should see something like this:

```
[02:49:47] Port scan | 10.0.0.2 | 15 ports tried on 192.0.2.10
[02:49:47] SYN flood | many | 100 SYN packets to 192.0.2.10:80
[02:49:47] ARP spoofing | 192.0.2.1 | MAC changed from 02:00:00:00:00:01 to 02:00:00:00:00:02
[02:49:47] Suspicious DNS | 10.0.0.2 | Very long name: 'a1b2c3d4e5a1b2c3d4e5a1b2c3d4e5'...
```

You can also scan the machine running NetWatch from another computer:

```
sudo nmap -sS <ip of the machine>
```

## Files

- `netwatch.py` captures the packets and runs the web page
- `detectors.py` has the detection rules
- `simulate.py` creates test attacks
- `index.html` is the web page

## Limits

- It only checks IPv4
- A very slow port scan will not be noticed
- A MAC address can also change for normal reasons, like a new router
- On a switched network it only sees the traffic that reaches its own machine
- It only warns, it doesn't block anything

## Warning

Only use this on networks you own or have permission to test.
