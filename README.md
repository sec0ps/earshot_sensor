# Earshot Sensor

Earshot is a passive RF (radio frequency) intrusion detection sensor built on the HackRF One. It sweeps the frequency ranges you tell it to protect, learns what normally transmits there and raises an alert when something new, unknown or out of place appears. A single sensor runs on its own. A fleet of sensors can be enrolled with the Earshot console, which manages their configuration, collects their events and correlates detections across sites the way any network IDS (intrusion detection system) correlates across sensors.

The sensor is open source under the MIT License and ships in the Red Cell Security va-pt toolkit. The console is a separate commercial product.

Earshot replaces rf_surveillance 1.x and is a rebuild of it. The capture and detection chain from 1.x reported strong signals as scanners and computed device fingerprints from the sensor's own receiver, so its alerts could not be relied on. See Migrating From rf_surveillance below.

## What It Detects

An unknown transmitter in a protected range is the core detection. The sensor compares every transmission it hears with the site baseline, which is the inventory of emitters it heard during a survey and an operator approved, and with the watch and ignore lists. A transmission that matches neither is reported with its frequency, occupied bandwidth, level, SNR (signal to noise ratio), duration, time and position. A transmission from a known emitter that is wider or stronger than usual, or that is heard outside the hours it normally operates, is reported as a deviation.

Jamming is detected as a raised noise floor across most of a band. A smaller sustained rise is reported as a floor rise, which is what a new interferer or a failing antenna looks like. Converter overload is reported separately, since every reading taken while the converter clips is unreliable. Detections inside a band that is being jammed are dropped rather than reported, because they describe the jammer and not a transmitter.

Rules decide what alerts and how severely. A rule matches on band, frequency range, SNR, duration, bandwidth, occupancy, baseline status, identified family and local hour of day. Any rule can also trigger a raw IQ (in phase and quadrature) capture of the transmission, saved as a SigMF (Signal Metadata Format) recording that opens in inspectrum, Universal Radio Hacker and other SigMF aware tools.

## What It Cannot Do

Power is measured in dBFS, decibels relative to the converter's full scale, not in dBm. Levels compare within one band and one gain setting only. A sensor calibrated against a reference can report an offset to dBm, and the console uses it when present.

The HackRF tunes one segment at a time, so every plan has a revisit time and a shortest burst it can reliably catch. Run `earshot_sensor.py --show-plan` to see both for the current configuration. A plan covering a few narrow bands revisits in tens of milliseconds. A plan covering hundreds of megahertz revisits in hundreds of milliseconds and will miss short bursts. Scope the plan to what needs protecting.

A receiver that is only listening does not transmit. Detecting a passive scanner relies on its local oscillator leakage, which is weak and only reachable at short range. That detector is in development and is described under Roadmap.

## Hardware

A HackRF One covers 1 MHz to 6 GHz, which is the range Earshot is designed around. Supported hosts are an x86 mini PC or NUC for fixed installs and a Linux laptop for field kits. Ubuntu 24.04 or Debian 12 or later is recommended. A GPS receiver served by gpsd is optional and gives each detection a position and the clock a GPS time source.

Use an antenna suited to the bands you sweep. No single antenna covers 1 MHz to 6 GHz well, and the sensor warns when a plan spans more than two octaves.

## Running It

From a checkout, the first start creates a virtual environment beside the code and installs the dependencies into it.

```bash
git clone https://github.com/sec0ps/earshot_sensor.git
cd earshot_sensor
python3 earshot_sensor.py --synthetic      # no radio, generated test tones
python3 earshot_sensor.py                  # live, first HackRF found
```

The first run writes `data/earshot_sensor.json`, the sensor configuration. Edit it to change the bands, rules, flags, reporting and syslog forwarding, then restart. `--preset KEY` builds the first configuration from one of the band plan presets listed by `--list-presets`.

To install as a service under systemd, run the installer as root from the checkout. It installs the HackRF tools, creates an `earshot` service account, places the code under `/opt/earshot`, keeps its data in `/var/lib/earshot` and starts the `earshot-sensor` service.

```bash
sudo ./deploy/install.sh
journalctl -u earshot-sensor -f
```

## Building a Baseline

A sensor without a baseline treats everything as unknown. Run a survey long enough to see the site's normal traffic, at least 72 hours to cover shift changes and scheduled systems, then approve it.

```bash
python3 earshot_sensor.py --survey 72
python3 earshot_sensor.py --apply-baseline data/surveys/survey_<timestamp>.json
```

Surveys of 24 hours or longer also record the hours each emitter was active, so an emitter heard outside its normal hours reports as a deviation. Review the survey file before approving it. Anything in it becomes known.

## Alerts

Every alert is written to the log and to `data/logs/alerts.jsonl`. When the configuration has a `syslog` target, alerts at or above its minimum severity are sent to it as CEF (Common Event Format) over TCP with TLS, TCP or UDP. This works in standalone and managed mode, so a SIEM (security information and event management) system still receives detections when the link to the console is down.

## Enrolling With the Console

The operator adds a sensor in the Earshot console and copies the enrollment token it issues, then runs the following on the sensor.

```bash
sudo /opt/earshot/venv/bin/python /opt/earshot/current/earshot_sensor.py \
    --data-dir /var/lib/earshot --enroll <token>
sudo systemctl restart earshot-sensor
```

The token carries the console address and a hash of the console's certificate authority. The sensor refuses to enroll unless the console presents that exact authority, then generates its own key, which never leaves the sensor, and receives a client certificate. From then on all traffic is mutual TLS and every connection is opened by the sensor, so nothing on the site needs to accept inbound connections. The console becomes the source of configuration and the sensor reports every event upstream through a local spool that survives outages. `--status` shows the current mode and identity and `--unenroll` returns the sensor to standalone operation.

The full protocol is in `docs/PROTOCOL.md` and the wire format is the `earshot_protocol` package under `protocol/`.

## Updates

An enrolled sensor installed with `deploy/install.sh` accepts updates pushed from the console only when they are signed with the Red Cell Security release key. `tools/release.py package` builds and signs a release from the current commit. The public key ships as `earshot/release_key.pub`. A build without that file refuses every update. A checkout is never updated in place and is updated with git.

## Versions

The version is the commit the code was built from, as the seven character id GitHub shows. A git checkout reports its current commit, with `-dirty` appended when it has uncommitted changes. An installed release reports the commit stamped into it at install or packaging time. `--status` prints it and every heartbeat sends it to the console. `version.txt` remains only so rf_surveillance 1.x installs see a change and pull this code.

## Development

```bash
python3 -m pytest -q tests protocol/tests
```

The tests need no radio. They run the full chain on synthetic tones, inject a jammer and drive a managed sensor against `tests/mock_console.py`, which implements the console side of the protocol with a real certificate authority.

## Roadmap

The next sensor features are monitoring profiles, an allowlist, band classification, passive scanner detection and drone identification. Monitoring profiles let one sensor protect several ranges at once with their own rules, for example a client's security radio band and the drone control bands together. The allowlist lets an operator declare known good stations that are logged but never alert. Band classification labels every detection from a frequency allocation table. Passive scanner detection looks for the local oscillator leakage a superheterodyne scanner emits at its tuned frequency plus its intermediate frequency, stepping at the channel spacing as it scans. It works at short range, inside a building or across a parking lot. Drone identification covers FAA Remote ID over Bluetooth LE and Wi-Fi, DJI DroneID, ExpressLRS and Crossfire control links and analog FPV (first person view) video.

## Migrating From rf_surveillance

The repository was renamed from `rf_surveillance` to `earshot_sensor`. GitHub redirects the old URL. A 1.x install that updates itself pulls Earshot, which no longer reads `rf_config.json` or `rf_detections.db`. Its configuration lives in `data/earshot_sensor.json` and needs to be set up again, and the 1.x detection history does not carry over.

## Legal

Earshot is receive only and transmits nothing. Passive monitoring is lawful in most jurisdictions, but recording or decoding the content of communications may not be. Confirm local law and the scope of your authorization before deployment.

## License

MIT License. Copyright (c) 2026 Keith Pachulski, Red Cell Security, LLC. keith@redcellsecurity.org, www.redcellsecurity.org.
