# MIRROR Local Pair

Pair a MIRROR Model II with a home Wi-Fi network without using the companion
app's account flow. The utility talks directly to the stock local
WebSocket/protobuf onboarding service exposed by the MIRROR setup access point.

This is an independent interoperability project. It is not affiliated with or
endorsed by MIRROR, lululemon, or their successors.

## Confirmed compatibility

The flow has been tested on one unit with:

- MIRROR Model II, hardware M1.1 revision A08
- OS 5.12.0
- local protocol 0.0.30

Other revisions may use different services or message schemas. Please open an
issue with the hardware revision, OS version, and protocol version if you test
another unit. Do not include Wi-Fi credentials or pairing codes in issues.

## Requirements

- A computer with Python 3.9 or newer
- macOS or Linux
- Physical access to a MIRROR you own or are authorized to administer
- A simple open or WPA/WPA2 personal (PSK) home network

No Python packages, lululemon account, USB cable, ADB access, or debug probe are
required. The script does not switch the computer's Wi-Fi for you.

## Usage

First join the MIRROR setup network manually. Its name normally looks like
`mirror-<serial>` and the computer should receive a `192.168.43.x` address.

Discover the unit:

```bash
python3 mirror_pair.py discover
```

If the MIRROR is already showing a four-digit pairing code, pair it and provide
home-network details:

```bash
python3 mirror_pair.py pair
```

The pairing code and Wi-Fi password are entered without terminal echo. The
password is not stored or written to a transcript.

If the used MIRROR is still associated with an old setup and will not enter the
pairing screen, explicitly reset it first:

```bash
python3 mirror_pair.py reset
```

The reset command displays the discovered serial and requires typing
`RESET-<serial>`. It erases local pairing, Wi-Fi settings, preferences, and
downloaded content, but leaves the stock OS installed. After the reboot, rejoin
the MIRROR setup network and run the `pair` command.

For a known address or serial:

```bash
python3 mirror_pair.py --mirror-ip 192.168.43.7 pair
python3 mirror_pair.py --serial 0123456789abcdef discover
```

For an open network:

```bash
python3 mirror_pair.py pair --security open
```

## What it does

1. Discovers the MIRROR's HTTP status service on `192.168.43.0/24`.
2. Opens the stock unencrypted WebSocket endpoint at `/socket` on TCP port 7000.
3. Sends a stable local `IdentifyRequest` identity.
4. If required, submits the four-digit on-screen code with `PairRequest`.
5. Sends the same `ConnectNetworkRequest` shape used by the former companion
   app. The MIRROR performs its own Wi-Fi scan and selects the access point.

The stable local identity is stored with owner-only permissions at
`~/.config/mirror-local-pair/identity.json`. Keep that file if you want the same
computer to remain trusted. It contains a local random token, not a lululemon
account credential.

## Security and limitations

- Use this only on hardware you own or have explicit permission to administer.
- The stock setup service is unencrypted. Run the tool only while physically
  controlling the MIRROR setup network; a nearby network observer could capture
  the home Wi-Fi password during provisioning.
- Connecting the MIRROR to the internet may allow stock services to download an
  update. Isolate it at the router first if preserving old firmware matters.
- WEP and enterprise EAP values exist in the protocol but are rejected by the
  stock onboarding path this tool implements.
- This does not provide ADB, root, a shell, secure-boot bypass, or custom firmware
  installation. It only replaces the local pairing and Wi-Fi onboarding step.

## Development

Run the dependency-free test suite:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
