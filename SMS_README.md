# SMS support for srsRAN 4G (srsEPC)

Adds SMS to **srsEPC**, which upstream srsRAN 4G does not implement. Built on release **23.04**.

## What this adds

- **Mobile-terminated** SMS — network → phone
- **Mobile-originated** SMS — phone → network
- **MSISDN routing** — one subscriber texts another subscriber's number
- **Persistent store-and-forward** — messages for an offline subscriber are queued and delivered when they next attach

## How it works (briefly)

The SMS payload rides inside the **EMM Downlink/Uplink NAS Transport** messages srsEPC already exchanges (3GPP TS 24.301 §8.2.12). Inside that container the layering is standard:

```
CP-DATA  →  RP-DATA  →  SMS-DELIVER / SMS-SUBMIT
(TS 24.011)           (TS 23.040), text GSM 7-bit packed (TS 23.038)
```

srsEPC already provided S1AP delivery and NAS security (integrity + ciphering). **Only the SMS service layer is new** — the CP/RP/TPDU build and parse, the MSISDN routing, and the store-and-forward queue.

## Using it

Runtime paths are configurable via environment variables (defaults in parentheses):

| Variable | Default | Purpose |
|---|---|---|
| `SRSEPC_SMS_ROUTING` | `sms_routing.csv` (relative to srsEPC's working dir) | MSISDN → IMSI map |
| `SRSEPC_SMS_FIFO` | `/tmp/srsepc_sms` | network-originated trigger |
| `SRSEPC_SMS_QUEUE` | `/tmp/srsepc_sms_queue` | store-and-forward persistence |

### Send network → phone (FIFO trigger)

srsEPC creates the FIFO on startup. Write `<IMSI> <message text>`:

```
echo "001010123456789 Hello from the network" > /tmp/srsepc_sms
```

Delivered immediately if the subscriber is attached; otherwise queued.

### Routing table — `sms_routing.csv`

Maps a dialable MSISDN to an IMSI, one mapping per line:

```
1000000001,001010123456789
1000000002,001010123456790
```

Put it in the directory you run srsEPC from, or point `SRSEPC_SMS_ROUTING` at it. When a phone sends an SMS to `1000000002`, srsEPC resolves it to that IMSI and delivers (or queues) it, using the sender's MSISDN as the originating address.

### Store-and-forward

A message for an offline IMSI is appended to the queue file and delivered, in order, the next time that IMSI attaches (hooked at the end of the attach procedure). A message is removed from the queue **only after the handset acknowledges it** (RP-ACK), so nothing is lost on a failed delivery.

### Log lines

Transactions are direction-labelled so you can follow them:

- `SMS DL>>` — network → phone (what we send: CP-DATA, RP-ACK)
- `SMS UL<<` — phone → network (what we receive: CP-ACK, RP-DATA, RP-ACK)
- `SMS route:` — MSISDN resolution and deliver-now/queue decisions
- `SMS deliver:` — per-message send with its TI / RP-MR and ack status

## Two gotchas worth knowing

These cost real debugging time:

1. **Increment the CP Transaction Identifier and the RP-Message-Reference per message.** Reuse the same TI and the UE returns **CP-ERROR (cause 81, "invalid Transaction Identifier")** on every message after the first — the transaction never closes and the TI stays occupied. Advance both per message, and CP-ACK the UE's RP-ACK so the transaction actually completes.

2. **The TI convention is direction-dependent** (TS 24.007 §11.2.3). For a **mobile-originated** transaction the *UE* allocates the TI, and the network must echo it back with the **flag inverted** (`resp_flag = 1 - rx_flag`). For network-originated (MT) messages the network allocates the TI. Get the flag wrong and the UE rejects the acknowledgement.

## Known limitations

- **Not formally advertised.** srsEPC never sends the **EPS Network Feature Support** IE, so SMS-over-NAS is not announced to the UE. It works on a handset performing a **combined EPS/IMSI attach**, but stricter basebands that require the advertisement may not use it.
- **Tested narrowly.** srsRAN **23.04** only, with a **single handset (Huawei Nova 3i)**. Treat other stacks and other srsRAN versions as untested.
- Single SMSC/short-code identity; no concatenated (multipart) SMS; MT text is GSM 7-bit only (a non-GSM7 mobile-originated message decodes to a placeholder rather than the text).

## Also included in this branch

- **PCAP live-flush fix** (`lib/src/common/pcap.c`): `fflush` after the global header and after each PDU write, so the S1AP PCAP can be opened while srsEPC is still running instead of only after a clean shutdown.

## Files changed

| File | Change |
|---|---|
| `srsepc/src/mme/nas.cc` | SMS service layer — CP/RP/TPDU build & parse, MT/MO, routing, store-and-forward worker, FIFO listener |
| `srsepc/hdr/mme/nas.h` | SMS declarations and shared state |
| `srsepc/src/mme/s1ap_nas_transport.cc` | Uplink NAS Transport SMS handling (CP-ACK / CP-ERROR / CP-DATA, ack signalling) |
| `lib/src/common/pcap.c` | PCAP live-flush fix |

Developed and tested against a standard **ADALM-PLUTO** SDR running **Phil Greenland's timestamping firmware**, with srsENB/srsEPC on the same host. Credit to Phil Greenland for that firmware.
