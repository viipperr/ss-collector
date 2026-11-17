# ss_collector

Data collector for screenshares.

It is published so it can be used during screenshares to collect data from computers, which is later used to build a baseline of what is normal. It contains no detections: it only collects the data and saves it to a zip file.

## Usage

Run it as administrator. When it finishes, it leaves a zip file in the Downloads folder.

## Building

Run `build.bat` (requires Visual Studio 2022 with the C++ tools).

## Licenses

Uses [miniz](third_party/miniz) for the zip file (MIT license, see `third_party/miniz/LICENSE`).
