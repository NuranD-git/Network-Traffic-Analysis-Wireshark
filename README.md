# Network Traffic Analysis Using Wireshark

Personal cybersecurity internship portfolio project | December 2026

A hands-on, offline network traffic investigation using Wireshark to analyze DNS resolution, HTTP communication, TCP connection establishment and Explicit Congestion Notification (ECN). The focus is packet-level evidence, protocol correlation and security-aware interpretation relevant to SOC analyst work.

## Project highlights

- Examined three public sample captures containing 560 packets in total.
- Correlated DNS queries and responses using transaction IDs and record types.
- Investigated HTTP requests, response headers and TCP reassembly.
- Verified a complete TCP three-way handshake using relative sequence and acknowledgment numbers.
- Correlated IPv4 CE markings with TCP ECE and subsequent CWR signaling.
- Documented findings, security implications and investigation limitations.

## Tools and investigation environment

| Tool | Purpose |
| --- | --- |
| Wireshark 4.6.10 | Packet inspection, display filters and protocol analysis |
| Windows 11 | Analysis workstation |
| Npcap 1.89 | Installed capture support; live capture was not required |

## Dataset

The project uses publicly available sample captures from the [Wireshark Sample Captures collection](https://wiki.wireshark.org/SampleCaptures). The captures are separate examples, not one continuous incident.

| Capture | Packets | Focus |
| --- | ---: | --- |
| `dns.cap` | 38 | DNS A, AAAA, CNAME and unsuccessful resolution |
| `http.cap` | 43 | HTTP GET and 200 OK response |
| `tcp-ecn-sample.pcap` | 479 | TCP handshake and ECN |

## Investigation workflow

```mermaid
flowchart LR
    A[Sample captures] --> B[Wireshark offline analysis]
    B --> C[Display filters and header inspection]
    C --> D[Packet correlation]
    D --> E[Security assessment and report]
```

1. Open each sample capture in Wireshark.
2. Apply protocol-specific display filters.
3. Inspect protocol headers and packet details.
4. Correlate requests, responses and TCP stream information.
5. Record findings and assess security significance without assuming malicious activity.

## Findings summary

| ID | Investigation | Evidence-based observation |
| --- | --- | --- |
| F01 | DNS A record | Frames 9 and 10: `www.netbsd.org` resolved to `204.152.190.12`; response time 48.911 ms. |
| F02 | DNS AAAA record | Frames 11 and 12: IPv6 address `2001:4f8:4:7:2e0:81ff:fe52:9a6b`; response time 237.668 ms. |
| F03 | HTTP GET | Frame 4: `GET /download.html HTTP/1.1`, host `www.ethereal.com`. |
| F04 | HTTP response | Frame 38: `200 OK`, Apache, HTML content length 18,070 bytes; request frame 4; response time about 3.94 s. |
| F05 | TCP handshake | Frames 1–3: SYN, SYN-ACK and ACK; observed handshake interval 452 ms; stream 0. |
| F06 | ECN | 179 ECE/CWR flag matches (including negotiation), 52 CE-marked packets, and 45 CWR matches after frame 50. |

Supplementary DNS observations included a CNAME relationship and an unsuccessful name lookup.

### TCP and ECN correlation

| Frame | Relative time | Observation |
| --- | ---: | --- |
| 1 | 0.000 s | SYN + ECE + CWR: ECN capability request |
| 2 | 0.371 s | SYN + ACK + ECE: ECN capability acceptance |
| 3 | 0.452 s | ACK: handshake completed |
| 48 | 6.823 s | Server data with IP CE marking and TCP CWR |
| 50 | 6.871 s | Client ACK + ECE; acknowledgment 8532 covers the end of frame 48's TCP data (7996 + 536) |
| 61 | 8.392 s | Subsequent server ACK + CWR |

The observed sequence is consistent with classic ECN congestion-control signaling. The exact ECE notification that triggered frame 61 cannot be established from the selected evidence alone.

## Wireshark display filters

| Filter | Purpose |
| --- | --- |
| `dns.qry.name == "www.netbsd.org"` | Investigate DNS queries and responses for a domain |
| `dns.qry.type == 28` | Identify AAAA queries and associated responses |
| `http` | Inspect decoded HTTP traffic |
| `tcp.flags.syn == 1` | Identify SYN and SYN-ACK packets |
| `tcp.port == 46557 && tcp.port == 80` | Inspect TCP packets matching the connection ports |
| `tcp.stream == 0` | Isolate the observed TCP conversation in the ECN capture |
| `tcp.stream == 0 && (tcp.flags.ece == 1 \|\| tcp.flags.cwr == 1)` | Identify ECN-related TCP flags |
| `tcp.stream == 0 && ip.dsfield.ecn == 3` | Identify IPv4 CE markings |
| `tcp.stream == 0 && tcp.flags.cwr == 1 && frame.number > 50` | Identify subsequent CWR signaling |

## Security assessment and limitations

- Plaintext HTTP exposes application-layer information to an observer with capture access; a 200 OK response does not establish content safety.
- DNS resolution, successful TCP handshakes and ECN flags do not independently establish compromise or an attack.
- The 52 CE-marked packets (10.9% of the ECN capture) are not necessarily 52 independent congestion events. The flag-match counts overlap and must not be added together.
- TCP's advertised receive window is not the sender's congestion window. The exact congestion window reduction, congestion location and root cause are not directly established by this evidence.
- The scope is selected offline sample traffic, not live production monitoring, endpoint attribution or a confirmed incident investigation.

## Skills demonstrated

Network traffic analysis, Wireshark display filtering, DNS and HTTP protocol inspection, TCP stream analysis, sequence and acknowledgment correlation, ECN interpretation, evidence-based security assessment and technical documentation.

## Reproducing the analysis

Download the sample captures from the source linked above, open them in Wireshark and apply the relevant filters. Frame numbers refer to the original sample files. No payload execution or active network testing is needed.

## Report and evidence

A detailed technical report was prepared with the findings and Wireshark evidence. Raw captures and separate screenshots are not required in this public repository; obtain the sample files from their original source.

## References

- [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures)
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
- [RFC 3168 — Explicit Congestion Notification](https://www.rfc-editor.org/rfc/rfc3168.html)
- [RFC 9293 — Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293.html)

## Conclusion

This project demonstrates foundational packet analysis and protocol correlation skills applicable to SOC investigation and network troubleshooting. Conclusions are limited to the observed sample traffic and documented evidence.
