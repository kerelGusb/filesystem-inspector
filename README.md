# Filesystem Inspector

Filesystem Inspector is a read-only desktop app for exploring ext2, FAT32, and Btrfs images. Each filesystem has its own plugin and uses the same interface.

Select a file to see its metadata in the structure tree. Select a field to highlight the corresponding bytes in the hex viewer.

## Installation and launch

Use Python 3.10 to 3.15. Run these commands from the project directory to install all three plugins and start the app.

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install ".[btrfs]"
.\.venv\Scripts\python -m fs_inspector
```

### Linux and macOS

```sh
python3 -m venv .venv
.venv/bin/python -m pip install ".[btrfs]"
.venv/bin/python -m fs_inspector
```

For subsequent launches, run only the last command for your platform.

Choose **File > Open images...** and select a filesystem image. For a Btrfs filesystem spanning multiple devices, select the device images together.
