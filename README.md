# zzz-fps-patcher

## THIS HAS CURRENTLY STOPPED WORKING

Zenless Zone Zero for Android caps the frame rate at 60 FPS. This rootless patcher changes Unity's `Application.targetFrameRate` setter in `libunity.so`. Any request of 60 FPS or more becomes 120 (or the value of `--fps`). Lower requests, such as the 30 FPS loading screens, are left alone. It then re-signs the full split-APK set with your own key.

The setter is found by its instruction pattern, not by a fixed address, so new game versions usually work without changes. If the pattern isn't found exactly once, the patcher stops without writing anything.

**Tested on:** POCO F8 Pro (SM8750), HyperOS 3, Android 16, ZZZ 3.2.0.

| Scene | Result |
| --- | --- |
| Title screen | 119.7 FPS |
| Gameplay | about 88 FPS average. About two-thirds of frames are at 8 ms; the rest are performance-limited at 16 ms. |

Results were measured from SurfaceFlinger frame statistics.

> Modifying the game client may break HoYoverse's terms of service. Use at your own risk. This repo contains no game files.



## Requirements

- Python 3.10 or newer
- Java 17 or newer (the one bundled with Android Studio, `jbr`, works)
- Android SDK build-tools 35 or newer (`zipalign -P` and `apksigner`)
- `adb`

## First install

1. **Pull the official APKs** from a phone that has the official game installed:
   ```bash
   adb shell pm path com.HoYoverse.Nap
   ```
   Then run `adb pull <path>` into an empty folder for every line it prints. You need `base.apk` plus all the `split_*.apk` files.

2. **Build:**
   ```bash
   python zzz_fps_patcher.py build --apks official --out out --build-tools <sdk>/build-tools/36.0.0 --keystore my-zzz.p12 --ks-pass file:my-zzz.password
   ```
   - The key is created if it doesn't exist. **Back it up.** Future updates must be signed with the same key.
   - Input APKs must carry the official signing certificate. This blocks tampered downloads.

3. **Save the game data.** Uninstalling the official app deletes about 35 GB of downloaded assets, so copy them out first:
   ```bash
   adb shell cp -R /sdcard/Android/data/com.HoYoverse.Nap/files /sdcard/ZZZ-files-backup
   ```

4. **Swap the apps.**
   1. Uninstall the official app.
   2. Run the `adb install-multiple -r ...` command printed by the build.
   3. Open the game once so Android creates its data folder, then close it before it starts downloading.
   4. Copy the data back:
      ```bash
      adb shell cp -R /sdcard/ZZZ-files-backup/. /sdcard/Android/data/com.HoYoverse.Nap/files/
      ```

   The tested migration copied the data from another app's folder rather than from `/sdcard`. The flow above follows the same steps.

5. **In-game:** go to Settings → Graphics and set the frame rate to **60**. The patch runs it at 120.

## Game updates

Google Play can't update the patched app, because it's signed with a different key. `update.py` does a whole update in one command.

**One-time setup:** copy `update-config.example.json` to `update-config.json` and fill in:
- the paths to `adb`, `java` and the build-tools folder
- the keystore and password file you used for the first install
- optionally, your phone's ADB `serial`

**Every update:** connect the phone, unlock it and run:

```bash
python update.py
```

On Windows you can double-click `Update.cmd` instead.

The script:

1. Checks that the installed game is signed with your saved key and reads its version.
2. Downloads the latest official bundle (XAPK from APKPure). Download hosts are not trusted on their own: every APK inside must carry the official ZZZ certificate.
3. Refuses a bundle that is older than or the same as the installed version.
4. Patches and re-signs with your key. A build of the same bundle prepared earlier is reused.
5. Installs it over the game with `adb install-multiple -r`. On Xiaomi phones, tap **Install** on the USB prompt.
6. Checks that the app ID and first-install time are unchanged, so your data was kept.
7. Opens the game so it can download the new content.

It never uninstalls or clears the game. If anything fails, the old version stays installed.

| Option | What it does |
| --- | --- |
| `--source FILE` | Use an official `.xapk`/`.apkm`/`.apks` bundle, APK or folder you downloaded yourself. You can also drag the file onto `Update.cmd`. |
| `--check` | Only check the phone, the installed version and the key. |
| `--prepare-only` | Build and verify without touching the phone. |
| `--download-only` | Only download the latest bundle. |
| `--no-launch` | Leave the game closed afterwards. |

`pre_install_shell` in the config runs `adb shell` commands just before installing, for example to stop a helper that depends on the old build.

**Doing it by hand:** get the new official split APKs, run `build` again with the **same** keystore, then run `adb install-multiple -r ...`.

If the build reports that the setter wasn't found, Unity's code changed and the pattern in `zzz_fps_patcher.py` needs updating. Nothing is installed in that case.

## Check the frame rate

```bash
adb shell dumpsys SurfaceFlinger --timestats -clear -enable
```

Play for 20 seconds, then run:

```bash
adb shell dumpsys SurfaceFlinger --timestats -dump
```

Find the `SurfaceView[com.HoYoverse.Nap/...]` layer. 120 FPS shows as `totalFrames` of about 120 × seconds, with most `present2present` intervals at `8ms`. When you're done, turn collection off:

```bash
adb shell dumpsys SurfaceFlinger --timestats -disable
```

## Self-check

```bash
python test_zzz_fps_patcher.py
```

This patches a synthetic ELF containing the real setter bytes. It runs the injected stub for edge-case requests and confirms the patcher refuses inputs that have no setter, two setters, or are already patched.

`python zzz_fps_patcher.py lib libunity.so out.so` patches a bare library. On 3.2.0 it reproduces the reference build byte for byte (SHA-256 `5e303ae9…2560`).
