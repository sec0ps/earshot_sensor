# Earshot Sensor to Console Protocol, Version 1.0

This document defines how an Earshot sensor talks to the Earshot console. The sensor is developed in the `earshot_sensor` repository and the console in `earshot_console`. The sensor is open source under the MIT License and ships in the va-pt toolkit. The console is a separate commercial product. The protocol sits between them and is published with the sensor, because anyone running the open sensor needs to know exactly what it sends and what it accepts. The wire format is defined in code in `protocol/earshot_protocol/models.py`. Where this document and the code disagree, the code is authoritative and this document is wrong.

## Operating Modes

A sensor runs in one of two modes. In standalone mode it reads its configuration from the local `earshot_sensor.json`, stores detections in its own SQLite database and raises alerts on the console and in its log. It can also forward to a local SIEM (security information and event management) system over syslog. Standalone is the free product and needs no console.

In managed mode the sensor has been enrolled with a console. The console becomes the only source of configuration, and the local configuration file is ignored apart from the bootstrap file that records the console URL, the sensor identity and the certificate paths. Detections still go to the local database first, then upstream. A managed sensor that loses its link to the console keeps sweeping, keeps detecting and keeps forwarding to any local syslog target it was configured with. It holds events in its outbound spool until the console is reachable again.

The enrollment client is part of the open sensor. The paid component is the console.

## Transport and Trust

All traffic is HTTPS and every connection is opened by the sensor. The console never connects to a sensor. Sensors sit behind site firewalls, NAT (network address translation) and cellular modems. A design that needs inbound reachability to the sensor would fail at most sites. Anything the console wants a sensor to do is delivered in the reply to the sensor's next heartbeat.

The console runs two TLS (Transport Layer Security) listeners. The public listener serves the web interface and can carry any certificate the operator chooses, including one from a public CA. The sensor listener serves every sensor route, and its server certificate is always issued by the console's own certificate authority (CA). Two routes on the sensor listener accept a connection without a client certificate, `/v1/ca.pem` and `/v1/enroll`, because a sensor that has not enrolled has nothing to present. Every other sensor route requires mutual TLS (mTLS), meaning the sensor presents a client certificate issued by the console CA. The console identifies the sensor from that certificate. No sensor route accepts a sensor identifier in the request body, so a compromised sensor cannot submit events as a different sensor.

The recommended deployment terminates the sensor listener in nginx with `ssl_verify_client optional` and the console CA as the only trusted client issuer. The application rejects any request to a route other than the two enrollment routes when no verified client certificate is present. nginx passes the SHA-256 fingerprint of the verified client certificate to the application in a request header. The application accepts that header only from the loopback interface and strips any copy of it arriving from outside. The application then maps the fingerprint to a sensor record and checks that the sensor is still active, which is how revocation works without a CRL (certificate revocation list) or OCSP (Online Certificate Status Protocol) responder.

## Enrollment

An operator adds a sensor in the console against a site. The console issues an enrollment token, which is a single string beginning `earshot1.`. The token carries the URL of the console's sensor listener, the SHA-256 hash of the console CA certificate, a token identifier, a 32 byte single use secret and an expiry time, which defaults to 24 hours. The console stores only a hash of the secret.

The operator runs `earshot_sensor.py --enroll <token>` on the sensor, then restarts the service. The sensor decodes the token, generates an ECDSA (Elliptic Curve Digital Signature Algorithm) P-256 key pair locally and writes the private key with mode 0600. The private key never leaves the sensor. The sensor builds a PKCS#10 certificate signing request (CSR) for that key and posts it to `/v1/enroll` with the token identifier, the secret and an inventory of its hardware and software.

The sensor first downloads the CA certificate from `/v1/ca.pem` without verifying the connection, then hashes it and compares the result with the CA hash in the token. A mismatch ends enrollment. On a match, that CA certificate becomes the only trust anchor for every later connection, including the enrollment request itself, which is made with full certificate and hostname verification. The system trust store plays no part. First contact is the only moment where a sensor has nothing else to trust, and pinning the CA named in the token means an attacker who intercepts the connection cannot present an acceptable certificate. That attacker cannot capture the secret or issue the sensor a forged identity.

The console checks the token and marks it used. It signs the CSR with a 90 day client certificate whose subject is the new sensor UUID (universally unique identifier) and returns the certificate, the CA chain, the sensor URL and the configuration version the sensor should fetch. The sensor writes these to its bootstrap file, switches to managed mode and starts heartbeating.

The heartbeat reply carries a `renew_after` time, set by default at two thirds of the certificate lifetime. After that time the sensor generates a new key, posts a new CSR to `/v1/sensor/renew` over its existing mTLS session and replaces both key and certificate once the new certificate is returned. A sensor that stays offline past certificate expiry cannot renew and has to be enrolled again with a new token. That limits how long a sensor stolen from a site stays useful to whoever took it.

Revoking a sensor in the console makes every sensor route return 403 for that certificate. An unenroll command, or the operator running `--unenroll` locally, deletes the client key and certificate and returns the sensor to standalone mode.

## Heartbeat

A managed sensor posts a heartbeat to `/v1/sensor/heartbeat` every 30 seconds unless the console sets another interval. The heartbeat reports the sensor's uptime, the configuration version it is running and whether that configuration applied cleanly, plus the clock source and offset, the current position, sweep statistics and SDR (software defined radio) status. It also reports host load, spool depth and software version.

The sweep statistics include revisit time and the shortest burst the current plan can reliably catch. These two numbers tell an analyst what the sensor can and cannot see. A sensor sweeping 200 MHz may revisit each segment every few hundred milliseconds, and a short keyfob burst can fall entirely between two visits. The console shows both figures next to every sensor so nobody reads an empty alert queue as an empty band.

The reply to a heartbeat carries the server time, the configuration version the console wants the sensor to run, the heartbeat interval, the certificate renewal time and any pending commands. The sensor compares the server time with its own clock and raises a clock event when they differ by more than two seconds.

The console marks a sensor late after three missed heartbeats and offline after five. A sensor going offline raises an alert on the console, since a sensor that has lost power or been removed cannot report that about itself.

## Events

The sensor sends three kinds of event. An emission event describes one transmission. An anomaly event describes a condition across a span of spectrum, such as jamming, a sustained rise in the noise floor or the converter overloading. A sensor event describes something that happened to the sensor itself, such as the SDR disconnecting, the clock losing sync, the spool overflowing or a baseline survey finishing. A configuration being applied or rejected is also reported as a sensor event. Every event carries a `type` field naming which kind it is.

An emission has three phases. The sensor sends `open` as soon as the detector confirms the transmission, so an alert does not wait for the transmitter to key off. While the transmission stays up the sensor sends `update` at the interval set in the reporting policy, so a jammer or a stuck carrier that never ends is still visible. The sensor sends `close` with the final duration and the averaged center frequency when the transmission ends. All three phases share one `emission_id`. Anomalies follow the same three phase pattern under an `anomaly_id`.

Each emission carries the measurement, the receiver context needed to interpret it, the baseline match and the identification. The measurement covers center frequency, mean center frequency, occupied bandwidth, peak and floor level, SNR (signal to noise ratio), duration and frame count. The receiver context covers gain, antenna, sample rate, resolution bandwidth and oscillator correction. The baseline match says whether the emission is a known site emitter, a known emitter behaving differently or unknown. The identification says what the emission is believed to be, how it was decided and with what confidence, along with any fields a decoder lifted from the signal. An emission also lists every rule it hit and any IQ (in phase and quadrature sample) recordings captured from it.

The sensor evaluates rules locally. Rules are a conjunction of simple predicates covering band, frequency range, SNR, duration, bandwidth, occupancy, baseline status, identified family and time of day. Every predicate in a rule has to match for the rule to fire. A small sensor can evaluate that in constant time per emission, and it means a sensor with a dead WAN (wide area network) link still alerts locally. Anything that needs several sensors or a long time window, such as the same unknown emitter appearing at two sites or an emitter that comes up every night at 0200, is evaluated on the console.

The reporting policy decides what goes upstream. In `alerts_only` mode the sensor sends emissions that hit a rule at or above the minimum severity, plus every anomaly and every sensor event. In `all_emissions` mode it sends every open and close the detector produces. The console uses that mode while surveying a site for its baseline and for spectrum inventory.

### Ordering, Acknowledgement and the Spool

Every event receives a `seq` number that increases by one for each event and never resets while the sensor stays enrolled. Every event also receives a random `event_id` generated on the sensor. Events go into a SQLite outbound spool on the sensor before anything is sent.

The sensor posts batches of up to 500 events to `/v1/sensor/events` in ascending `seq` order and keeps one batch in flight at a time. Batches over 8 KB are gzip compressed. The console stores the batch and replies with an acknowledgement carrying `ack_seq`, the highest sequence number it has durably stored or deliberately discarded. The sensor deletes everything at or below `ack_seq` from the spool and sends the next batch.

The console treats a repeated `event_id` as a duplicate and stores it once. That makes it safe for the sensor to resend a batch whose acknowledgement was lost. An event that fails validation is acknowledged anyway and written to a dead letter table on the console with the error. Resending an invalid event would fail the same way every time and would stop every event queued behind it.

The spool has a size ceiling set by `spool_max_mb` in the reporting policy, 512 MB by default. When the ceiling is reached the sensor drops the oldest emission updates first, then the oldest emission and anomaly events. It never drops sensor events. It records one `spool_overflow` sensor event giving the count and the sequence range dropped. The console also sees the gap in `seq` and shows how many events were lost and when.

## Configuration

Configuration is a single versioned document owned by the console. It contains the band plan, gain and oscillator correction, detector thresholds, the approved site baseline, watch and ignore lists, rules, the reporting policy, the IQ capture policy, an optional local syslog target and retention. Each change in the console produces a new version number.

When a heartbeat reply names a configuration version higher than the one the sensor is running, the sensor fetches it from `/v1/sensor/config/{version}` and validates it against the schema and against its own hardware. A band outside the tuning range of the attached SDR fails that second check. A configuration that validates is applied between sweeps, so the detector never sees a frame from the old plan tagged with the new one. The sensor reports `applied` in its next heartbeat and sends a `config_applied` event. A configuration that fails validation is not applied. The sensor keeps running the previous version, reports `rejected` with the error and sends a `config_rejected` event.

The bias tee is always off unless the configuration turns it on explicitly. It puts 3.3 V on the antenna port, and a passive antenna or splitter that is not built for it can be damaged.

## Baseline

The baseline is the list of emitters a site expects to hear. It is what turns a spectrum monitor into an intrusion detection system, because the alert that matters at most sites is a transmitter that was not there last week.

A baseline is built by sending a sensor a `rebaseline` command with a survey duration of at least ten minutes. In practice 72 hours or more covers a full weekly cycle of shift changes and scheduled systems. During the survey the sensor reports in `all_emissions` mode and uploads a summary of every emitter it heard as a `baseline_survey` artifact when the survey ends. An analyst reviews the survey in the console, labels what is legitimate and approves it. The approved baseline goes back down in the next configuration version. Each baseline emitter can carry the hours of day it is normally active, so a legitimate radio transmitting at an unusual hour reports as a deviation.

## Commands

Commands are delivered in the heartbeat reply and each carries an expiry time. A sensor that receives a command after its expiry reports it `expired` and does not run it, which stops a sensor coming back from a day offline from replaying a stale capture request. The sensor reports each command's outcome to `/v1/sensor/commands/{command_id}/result`.

| Command | Effect |
|---|---|
| `rebaseline` | Run a baseline survey for the given duration and upload the result |
| `capture_iq` | Record IQ at a given frequency and rate for up to 30 seconds and upload it |
| `restart_sweep` | Restart the capture engine without restarting the process |
| `calibrate_ppm` | Measure oscillator error against a reference signal and apply it |
| `upload_logs` | Bundle and upload sensor logs |
| `update_software` | Download, verify and install a signed release |
| `unenroll` | Delete the client key and certificate and return to standalone mode |

The sensor runs nothing outside this list. There is no shell command and no arbitrary file transfer, so control of the console does not become remote code execution on every sensor in the fleet.

## Artifacts

IQ recordings, log bundles and baseline surveys are uploaded as multipart posts to `/v1/sensor/artifacts`. The first part is the artifact metadata, which includes the SHA-256 of the file. The second part is the file itself. IQ is uploaded in SigMF (Signal Metadata Format), as a tar of the `.sigmf-meta` and `.sigmf-data` pair, so any SigMF aware tool can open a recording without this project's code. The automatic capture policy has a daily size ceiling, so a busy rule cannot fill the backhaul with IQ.

## Software Updates

The sensor never updates itself from a Git repository. The `git reset --hard` update carried over from rf_surveillance 1.0.5 is removed. A release is a package signed with the Red Cell Security release key, which is an Ed25519 key. The signature covers the SHA-256 of the package. The matching public key is built into the sensor.

A sensor's version is the short id of the git commit it was built from, and that id is what the heartbeat reports and what a release's `version` field carries. Releases are installed side by side under their commit id.

The console can tell a sensor which release to install, but the sensor checks the signature against its built-in key before installing anything. A compromised console can therefore move a sensor between legitimately signed releases but cannot push code of its own. A standalone sensor can check for new releases against GitHub releases and applies the same signature check.

## Time and Position

Every timestamp on the wire is UTC (Coordinated Universal Time) in ISO 8601 format with an explicit offset. Timestamps without a timezone are rejected. Each heartbeat reports where the sensor's clock is disciplined from (GPS, PTP, NTP, the real time clock or nothing) and the estimated offset. The console weighs cross sensor correlation by that clock quality. GPS (Global Positioning System) or PTP (Precision Time Protocol) discipline is good to well under a microsecond. NTP (Network Time Protocol) over a WAN is good to a few milliseconds. An undisciplined clock can drift by minutes, which is enough to pair the wrong transmissions across two sites. TDOA (time difference of arrival) location of an emitter needs GPS or PTP on every sensor involved.

A sensor reports its position from a GPS receiver when one is attached. Otherwise it reports the position entered at installation, marked as configured.

## Power Units

Levels are reported in dBFS, decibels relative to the converter's full scale at the gain in use. dBFS is not dBm (decibels relative to one milliwatt), and the two are not interchangeable. A dBFS reading is comparable only within one band, one antenna and one gain setting. A sensor that has been calibrated against a reference signal reports the offset from dBFS to dBm at the antenna port in its receiver context, and the console uses that offset to show absolute levels. An uncalibrated sensor is always shown in dBFS.

## Versioning

Every sensor request carries the `X-Earshot-Protocol` and `X-Earshot-Sensor-Version` headers. A minor protocol version may add optional fields. Both sides ignore fields they do not recognize, so a sensor one minor version ahead of the console still works. Removing a field, renaming one or changing what it means is a major version change, which moves every route from `/v1` to `/v2`. The console serves the current and previous major version for at least twelve months after a major release and returns 426 to a sensor on a major version it no longer serves.

## Errors and Retry

Errors are returned as RFC 9457 problem detail bodies. The sensor retries 5xx responses, 429 responses and connection failures with exponential backoff, starting at 2 seconds and capped at 300 seconds, with full random jitter. A fleet that lost the console together would otherwise return together and overload it. The sensor obeys `Retry-After` and `retry_after_s` when the console supplies them. A 4xx response other than 429 is not retried. The sensor logs it, raises a sensor event and moves on, except a 403, which means the sensor has been revoked and stops all upstream traffic.

## Route Summary

| Route | Method | Listener | Body | Reply |
|---|---|---|---|---|
| `/v1/ca.pem` | GET | Sensor, no client certificate | None | PEM CA certificate |
| `/v1/enroll` | POST | Sensor, no client certificate | EnrollRequest | EnrollResponse |
| `/v1/sensor/renew` | POST | Sensor, mTLS | RenewRequest | RenewResponse |
| `/v1/sensor/heartbeat` | POST | Sensor, mTLS | Heartbeat | HeartbeatAck |
| `/v1/sensor/events` | POST | Sensor, mTLS | EventBatch | EventBatchAck |
| `/v1/sensor/config/{version}` | GET | Sensor, mTLS | None | SensorConfig |
| `/v1/sensor/commands/{id}/result` | POST | Sensor, mTLS | CommandResult | 204 |
| `/v1/sensor/artifacts` | POST | Sensor, mTLS | ArtifactMeta and file | ArtifactAck |

## Implementation Notes

The protocol package installs on its own with `pip install "git+https://github.com/sec0ps/earshot_sensor#subdirectory=protocol"`, which is how the console takes it as a dependency. Running `python -m earshot_protocol.export_schema schema/` writes a JSON Schema for every top level message for anyone integrating without Python.

The console CA has to issue certificates that pass strict X.509 verification, because Python 3.13 and later verify with `VERIFY_X509_STRICT` by default. The CA certificate needs the basic constraints, key usage and subject key identifier extensions. Every certificate it issues, server and client, needs the authority key identifier and subject key identifier extensions. A certificate missing them fails the TLS handshake with "Missing Authority Key Identifier". `tests/mock_console.py` in this repository issues certificates the correct way and serves as a working reference.

The console is FastAPI on PostgreSQL. It uses SQLAlchemy 2 with Alembic for migrations and the Pydantic models from this package directly as its request and response types, which removes any separate serialization layer that could drift from the protocol. Events go in a PostgreSQL table partitioned by month, or a TimescaleDB hypertable where that extension is available, with the sensor identifier and observation time as the leading index. The console owns the alert lifecycle, cross sensor correlation, the baseline review workflow and notification delivery.

On the sensor, the capture and detection chain is replaced with the HackRF ctypes binding, PSD (power spectral density) estimator, segment planner and burst detector from Picket. The detector's open, update and close output maps directly onto the emission phases defined above. The sensor's existing alert formatting, threat scoring and SIEM forwarding sit on top of that chain unchanged in purpose.
