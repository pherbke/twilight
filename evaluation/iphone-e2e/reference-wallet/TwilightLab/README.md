# Twilight on the EUDI reference wallet

Can an offline reader remember a revocation while accepting another credential from the same registry? One physical iPhone holds both synthetic credentials in an adapted build of the European Commission's reference wallet. A Mac reads three presentations per sequence over paired USB or local Wi-Fi. The reader applies a stateless policy and per-credential denial memory to each authenticated receipt.

| Presentation | Holder's usable checkpoint | Expected authenticated status | Stateless service | Service with memory |
|---|---|---|---|---|
| Target after revocation | Newest, epoch 1 | REVOKED | Deny | Deny and remember |
| Same target after withholding the newer witness | Older, epoch 0 | VALID at epoch 0 | Allow | Deny |
| Distinct valid control in the same registry | Older, epoch 0 | VALID at epoch 0 | Allow | Allow |

## What runs where

The branch starts at EUDI iOS wallet commit `b583f35f8b43bd628547654ff5010bbb9446edd3`, the host pin used in Airplane Mode. The resolved WalletKit is `60c46fc3ae9851d1b9839df3ff9619827cccb4f0`. The branch adds test enrollment, a checkpoint selector and a pinned local reader to the wallet. The reference wallet's presentation coordinator, SD-JWT builder and device-key signer produce each response. In automated mode the app approves the single requested `lab_label` disclosure for the enrolled test document. Each credential uses a separate P-256 key created in the phone's Secure Enclave. The host issues synthetic credentials and signed lists. The verifier trusts its experiment issuer key and the key it enrolled for each credential. The registry and permanent index are signed credential claims. The status-list encoding and bit check come from Twilight's reference implementation.

The signed Twilight offer admits both checkpoint digests. The holder selects the latest fresh, offered list still in its active evidence store and returns its signed bytes in OpenID4VP state. The wallet signs a key-binding JWT whose nonce commits to the complete offer and the selected digest. The verifier authenticates both signatures, the holder key, audience, nonce, disclosure, epoch identity and age at receipt. Its SQLite transaction consumes the challenge and records the decision with any denial. Enrollment and the reader share the lab computer. Presentation uses local HTTPS direct POST with an app-specific test CA and the SDK's redirect-URI profile. The signed Twilight envelope authenticates the reader separately. The run exercises neither public EUDI trust lists nor proximity/BLE, natural witness loss, a phone-based verifier or a latency distribution. Treat wallet builds, host checks and physical receipts as distinct evidence.

## Preparation without a device

Use Xcode with the iPhoneOS SDK (Swift 6.2+), Python 3.12 and cryptography 43.0.3. On the development Mac the verified interpreter is `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3`. Run these from the repository root. The check uses no sockets or mobile devices.

```sh
work=$(mktemp -d)
xcrun swiftc -j 1 -module-cache-path "$work/cache" Wallet/TwilightRequest.swift TwilightLab/RequestCheck.swift -o "$work/selector"
python3.12 TwilightLab/check.py --selector "$work/selector"
```

## Signed build and USB runs

1. Build the dev scheme. The script adapted from Airplane Mode uses a fresh directory, the committed package pins and one build job. Without a team it produces an unsigned app. For a signed build, use your own development team and a new build directory. Xcode selects a compatible installed development profile locally for the team. Set `TWILIGHT_PACKAGE_SEED` to a local SwiftPM cache to seed a private copy of its repositories and binary artifacts. A matching Apple Development identity and provisioning profile must already be available for signing. Package resolution may need Internet **before** isolation. The result is the lab app with bundle ID `org.twilightlab.wallet`. The build script only builds. Install the resulting app on the designated research iPhone with Xcode's Devices and Simulators when that device is free. Use a device passcode, Developer Mode, and complete the reference wallet's initial onboarding. Keep the Dev scheme.

   ```sh
   TWILIGHT_APPLE_TEAM=YOUR_TEAM bash TwilightLab/build.sh "$PWD/.twilight-build-signed"
   ```

2. Connect the paired, unlocked iPhone to the Mac by USB, enable airplane mode and disable Wi-Fi. In each terminal set `DEVICE` to the paired device's hardware identifier and `RUN_DIR` to the absolute path of the new run directory. Use `iproxy` from libusbmuxd with support for `-l` (USB only). Start the relay in its own terminal. It forwards the TLS stream to the reader on loopback. The app validates the lab CA for that origin.

   ```sh
   python3.12 TwilightLab/usb_relay.py --device "$DEVICE"
   ```

3. Initialize the continuous run and start the Mac reader. Its sandbox denies outbound network connections. In a second run, initialize a fresh directory and replace `--stop-after 3` with `--restart-after-first`. The latter closes the first reader process after receipt one, then starts a second reader on the same SQLite database.

   ```sh
   python3.12 TwilightLab/reader.py init "$RUN_DIR" --origin https://127.0.0.1:18446
   sandbox-exec -p '(version 1)(allow default)(deny network-outbound)' python3.12 TwilightLab/reader.py serve "$RUN_DIR" --bind 127.0.0.1 --stop-after 3
   ```

4. From another terminal, run the controller. It copies the new setup into the app's USB inbox, launches the app, waits for all three presentations and asks the reader to verify the stored responses. The app checks the run ID and signed lists, saves the setup with file protection and removes the inbox copy. Keep the screen unlocked and the cable connected until the controller reports the three decisions. Stop the relay with Ctrl-C after both runs.

   ```sh
   python3.12 TwilightLab/run_usb.py --device "$DEVICE" "$RUN_DIR"
   python3.12 TwilightLab/reader.py report "$RUN_DIR"
   ```

The older list starts at an age of 65 minutes and the verifier accepts evidence up to two hours old. Preserve an expired or partial run and initialize a different directory for a fresh sequence. The uninterrupted and restarted runs use independent fixtures. Keep the raw databases, provisioning files, private keys and enrollment bearer tokens local. The review artifact contains the signed synthetic responses and their public verification inputs.

## Signed pre-second check and WLAN series

Use the same installed wallet for the reduced receipt log. With the phone on USB, `python3.12 TwilightLab/run_minimal_usb.py --device "$DEVICE" "$RUN_DIR" minimal-log.json` runs the third USB condition in a fresh directory. It starts the relay itself.

For the timed series connect the phone and Mac to the same local Wi-Fi. USB serves only device control, provisioning and post-run audit recovery. Start with an empty series directory. The tool deliberately opens the Twilight app once per sequence.

```sh
python3.12 TwilightLab/wifi_series.py run --device "$DEVICE" --wifi en0 "$SERIES_DIR" wifi-series.json
python3.12 TwilightLab/wifi_series.py check wifi-series.json
```

`check` is device-free. Each pair of later offers commits to the pre-second signed state check. After an interrupted series, `assemble` operates entirely on existing receipts and timed records and requires all twenty completed sequences. If the post-run archive key was lost, it labels the corresponding first list as verified live only. In all modes `evidence.py` checks the original holder signatures and the hash links from the boundary to the later offers. Use `wifi_series.py check --tex paper/results/wifi.tex wifi-series.json` from the appropriate paths to regenerate the printed median and quartile macros.

## Optional manual presentation

The app also supports a dedicated local network. Choose the Mac's actual lab interface address and generate a new directory. Transfer its `holder.json` privately to Files on the iPhone.

   ```sh
   LAB_IP=192.168.50.2
   RUN_DIR="$PWD/.twilight-run-01"
   python3.12 TwilightLab/reader.py init "$RUN_DIR" --origin "https://$LAB_IP:18443"
   python3.12 TwilightLab/reader.py serve "$RUN_DIR" --bind "$LAB_IP"
   ```

In the app choose **Twilight → Import reader setup**, then **Enroll two test credentials**. Allow local network access. Disconnect the lab network's WAN uplink and disable cellular on the test phone, keeping its lab Wi-Fi connected.

Tap **Present to lab reader** and approve the target disclosure using the normal wallet UI. Return to **Twilight**, tap **Withhold the newer witness** once and present twice more, approving the target and then the control. Reopening the reader with the same run directory preserves its observations.


## Provenance

Airplane Mode contributed the official wallet base and its isolated host build procedure (`integrations/offline-window-ios/build-host.sh`, original MIT notice alongside this file). Twilight supplies the experiment, issuer, verifier and two unchanged reference modules in `twilight/`. The EC app and pinned libraries retain their upstream licences. No Airplane Mode measurements are used.

[Official EUDI iOS wallet source at the experiment pin](https://github.com/eu-digital-identity-wallet/eudi-app-ios-wallet-ui/tree/b583f35f8b43bd628547654ff5010bbb9446edd3) · [WalletKit OpenID4VP presentation implementation](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/blob/60c46fc3ae9851d1b9839df3ff9619827cccb4f0/Sources/EudiWalletKit/Services/OpenId4VpService.swift)
