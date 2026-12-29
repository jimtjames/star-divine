# star-divine

Proof of concept overrides for baked-in RAW corrections for Sony A7R-III, firmware 3.10.

`all_overrides.py` turns off five RAW processing steps over USB. 
It changes five bytes in the camera's RAM. Switching the camera off brings the stock processing back.

> **At your own risk.** This uses Sony's service mode to write to camera memory. It is **only for the ILCE-7RM3 with firmware 3.10**; the addresses are almost certainly wrong for
> any other model or version. It has been tested on one camera.
> The project is not affiliated with Sony.

## Motivation

The A7R III bakes-in post-processing steps into its RAW data before writing the file, designed to hide defects in ordinary photography. These include spatial filtering for removing noise and hot pixels, color shading correction for CRA-mismatches, global RAW-scaling for hiding nonuniformities in photosite saturation, per-row gain on the left side of the sensor, and crosstalk correction for neighbors to PDAF photosites. 

While these corrections are useful for correcting defects encountered in typical daylight photography, they can destroy detail (such as single or few-pixel stars) or otherwise introduce errors (like polygonal or circular rings) that do not calibrate out in a typical astrophotography capture pipeline (where flats and darks are used for calibrating vignetting and dark current, and rejection-stacking for removing hot pixels and noise). Therefore, it is desirable to astrophotographers to be able to disable each of these RAW correction steps.

## Hardware Blocks and Associated Corrections

Through tracing the firmware, we found that each of these steps is controlled by a (seemingly fixed-function) hardware block within the DFE, with memory-mapped control registers accessible from the Liro RTOS (`av-cam.bin`) before each frame readout.

| Override | Hardware block (DFE 0xfc000000 window) | Hardware function vs. Firmware configuration | Specific Defect |
| :--- | :--- | :--- | :--- |
| LGA | `IfmtLga` (`+0xa3e00..a3ffc`, ch0/ch1) | Applies fixed-point gain to the rows on the left half of the sensor. The firmware loads a 32-node factory calibration table (camera-specific) and enable bit. | Primarily horizontal banding on the left half of the sensor. Does not calibrate out due to integer rounding, which can appear in heavily-stretched astrophotography |
| PGA | `ImgPga` (`+0xa5c00`, ch0/ch1) | Multiplies pixels by a fixed-point gain. The firmware computes and writes the 133/128 scale factor (or unity 1.0). The separate `IfmtPga` (`+0xa3c00`) carries any real digital ISO gain and is not touched. | Reduces max highlight headroom slightly (about 0.05 EV), while introducing concentric ring artifacts due to integer rounding. |
| MXCM | `ImgMxcm` (`+0xa5200..a548c`) | Applies the PDAF-neighbor crosstalk formula. The firmware loads the T1/T2/T3 tables, geometry, and bypass bit (`+0xa5290` bit 4). | The 7 green pixels around each pair of PDAF photosites are slightly reduced, and a small contribution of the neighboring blue pixels is added (away from the center, a little red is also added or removed). For very faint signals, the integer rounding leaves a fixed pattern that cannot calibrate out. |
| SHD | `ImgShd` (`+0xa5500..a57ac`) | Computes radial distance and linearly interpolates 32-knot gain curves to correct shading. The firmware picks a mode (0 = disabled, 1 = menu "Auto", 4 = menu "Off" with a recognized lens, which is **still active**) and writes centers, rates, and tables. | Produces concentric colored rings or polygons with some lenses, which when combined with integer rounding, do not calibrate out with flat frames. |
| Lim28 | `ImgSrsw` (`+0xa5f00..a5f1c`; HEAD half `HeadZdl` at `+3380`) | Executes the 8-neighbor spatial clamp. The firmware writes the enable bit (`+0xa5f00`) and short vs. 4+ s thresholds (`+0xa5f10/14`), which come from a stored table (T, below). | Applies the "star eater" filter on 4+s exposures, which deletes single-pixel stars, removes the cores of small stars, and can otherwise color-cast small stars. On shorter exposures it still clamps differences of 1 to 2 values, which alters the noise in calibration frames. |

All of these are overriden by `all_overrides.py`. There are few more post-processing steps or defects that we don't disable:
- The PDAF pixels themselves (a small subset of the blue ones) are still interpolated from their neighbors. Since these pixels don't actually record useful signal (they have masks for sake of phase detection, so they don't record valid blue values), the raw values are probably not useful for astrophotography anyway.
- Defective pixels are similarly interpolated from their neighbors. We didn't remove this for the same reason: the raw sensor readings are also not useful for these pixels. These are fairly small in number, so dithering and stacking should take care of them anyway.
- Some extremely faint left/right differences remain, such as a blue seam between the halves and some very faint low-frequency rings in the right half. We suspect that these are just physical artifacts of the sensor. We didn't find anything remaining in firmware that would cause them.

## Setup

We recommend [uv](https://docs.astral.sh/uv/) for package management, Python 3.12 or later, and the system library libusb 1.0 (`libusb1` on Fedora, `libusb-1.0-0` on Debian and Ubuntu).
We only tested this toolchain on Fedora 45.

```sh
git clone https://github.com/jimtjames/star-divine.git
cd star-divine
uv sync --locked
uv run python -B all_overrides.py --dry-run set    # simulated camera, no USB
```

## Use

1. Check in the camera's menu that the firmware version is 3.10.
2. Charge the battery and set **USB Connection** to **Mass Storage**.
3. Connect the camera and switch it on. If your computer mounts the memory card, unmount it. Connect no other Sony camera.
4. Start with `probe`, which writes nothing to the camera's memory. Then turn the corrections off:

   ```sh
   sudo .venv/bin/python -B all_overrides.py --list
   sudo .venv/bin/python -B all_overrides.py --live probe --firmware-shown 3.10
   sudo .venv/bin/python -B all_overrides.py --live set   --firmware-shown 3.10
   ```

5. **Success is exit code 0 and `RESULT: complete`.** For anything else, see [If something goes wrong](#if-something-goes-wrong).
6. Unplug USB, let live view run for a few seconds, and check that the camera shoots normally.

Unplug and reconnect the camera between two runs, as a given run will kill the USB session. You can also set or restore a subset of corrections at a time:

```sh
sudo .venv/bin/python -B all_overrides.py --live set lim28 shd  --firmware-shown 3.10   # only these two
sudo .venv/bin/python -B all_overrides.py --live restore mxcm   --firmware-shown 3.10   # one correction back on
sudo .venv/bin/python -B all_overrides.py --live restore        --firmware-shown 3.10   # all five back on
```

`pga`, `lim28`, `shd` and `lga` have a fixed order, so the tool refuses some partial changes, such as `restore lim28` while `lga` is off. It then says what to restore first.

## Taking photos

- Run `set` again whenever the camera was switched off. The power switch resets all five, even with the battery left in. Whether they survive auto power-save is untested; run `probe` if in doubt.
- Take lights, flats and darks with the same overrides. Failure to do so probably reuslts in artifacts. This is especially important for darks, flats, and dark-flats. Biases probably also benefit.
- Expect hot pixels in long exposures. The Lim28/star eater filter hides them on the stock settings. Darks and dithering should help with these. You might also see these in live-view, as post-processing is active there too.
- `mxcm` helps most with faint backgrounds, such as under dark skies and with narrowband filters. Under a bright sky, stock is probably as good, though the difference is pretty small.
- Bulb and long-exposure noise reduction drop the RAW data to 12-bit, even though the metadata says 14. For 14-bit, use timed exposures in single shooting with noise reduction off.

## If something goes wrong

If a run doesn't end with `RESULT: complete`, **don't retry.** Switch the camera off, unplug USB, and remove the battery to ensure any RAM writes are cleared. Put the battery back in and confirm that shooting works as expected.
The output and the files in `runs/` say what happened. The tool never retries or undoes anything by itself.

## What it does to the camera

**The overrides are only in RAM, but a session does write to the camera's flash:** Sony's firmware keeps its own logs.

- Injection happens through a service login. Every login, `probe` included, replaces the oldest of ten entries in the camera's `/setting/.hasp` and calls `sync()`, which can also write out other pending data.
- If `/setting/.etools` exists (it did on one tested camera), every login and every override written, `restore` included, rewrites that 4096-byte log and replaces an old entry.

We expect that these writes won't intefere with the camera's operation.

**Safeguards:**

- Only ten packets can be written: the five bytes below, each either stock or off.
- Before any write, 21 blocks of camera memory must match the SHA-256 of firmware 3.10, and the settings around the five bytes must be as expected.
- Every write is read back. At the first mismatch the tool stops.

| Name | Address | Stock | Off |
|---|---|---|---|
| `pga` | `0x046435f5` | `0x00` | `0x10` |
| `lim28` | `0x0466167b` | `0x00` | `0x01` |
| `shd` | `0x0466167d` | `0x00` | `0x01` |
| `lga` | `0x0466167a` | `0x00` | `0x01` |
| `mxcm` | `0x0435778c` | `0x14` | `0x00` |

## Tests

```sh
python3 -B test_all_overrides.py        # about 20 seconds   
python3 -B test_all_overrides.py 1 2 4  # only these sections
```

They need no camera and no Sony firmware. The camera and its memory are simulated, so they only check the tool's logic.

## Licence and credits

GPL-3.0, see [LICENSE](LICENSE). The login keys in [senser_keys.py](senser_keys.py) come from [Sony-PMCA-RE](https://github.com/ma1co/Sony-PMCA-RE)
(MIT, Copyright (c) 2015 ma1co). Special thanks to Mark Shelley for his excellent documentation of several RAW corrections, including Star Eater/Lim28, colored concentric polygons/SHD, RAW-scaling/PGA, and left-side banding/LGA. See his article [here](https://www.markshelley.co.uk/Astronomy/camera_summary.html#SonyA7SII_A7III_A7RIII).
