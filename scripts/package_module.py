#!/usr/bin/env python3
"""
Builds a flashable Magisk / KernelSU / APatch / FolkPatch module ZIP for NishTools.
Supports either:
  1. Converting an existing NishTools release ZIP (--from-zip)
  2. Patching stock framework.jar & services.jar via package_release.py (--framework-in & --services-in)
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile

UPDATE_BINARY = r"""#!/sbin/sh
#################
# Initialization
#################
umask 022
ui_print() { echo "$1"; }

require_new_magisk() {
  ui_print "*******************************"
  ui_print " Please install Magisk v20.4+! "
  ui_print "*******************************"
  exit 1
}

OUTFD=$2
ZIPFILE=$3

mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ $MAGISK_VER_CODE -lt 20400 ] && require_new_magisk

install_module
exit 0
"""

UPDATER_SCRIPT = "#MAGISK\n"

CUSTOMIZE_SH = r"""#!/system/bin/sh
SKIPUNZIP=0

MODULE_API="__MODULE_API__"
MODULE_DEVICE="__MODULE_DEVICE__"

if [ "$APATCH" = "true" ]; then
  ROOT_ENV="APatch / FolkPatch"
elif [ "$KSU" = "true" ]; then
  ROOT_ENV="KernelSU"
else
  ROOT_ENV="Magisk"
fi

ui_print "========================================"
ui_print " NishTools Systemless Module"
ui_print " Environment : $ROOT_ENV"
[ -n "$MODULE_DEVICE" ] && ui_print " Target ROM  : $MODULE_DEVICE"
[ -n "$MODULE_API" ] && ui_print " Target SDK  : API $MODULE_API"
ui_print "========================================"

DEVICE_API="$(getprop ro.build.version.sdk)"
if [ -n "$MODULE_API" ] && [ -n "$DEVICE_API" ] && [ "$DEVICE_API" != "$MODULE_API" ]; then
  abort "! SDK mismatch: device is API $DEVICE_API, module was built for API $MODULE_API!"
fi

hide_stock_file() {
  local target="$1"
  [ -e "$target" ] || return 0
  mkdir -p "$MODPATH$(dirname "$target")"
  if [ "$KSU" = "true" ] || [ "$APATCH" = "true" ]; then
    REMOVE="$REMOVE $target"
  fi
  rm -f "$MODPATH$target"
  mknod "$MODPATH$target" c 0 0 2>/dev/null || : > "$MODPATH$target"
  ui_print "  - Hide stock preopt: $target"
}

ui_print "- Hiding stale stock ART pre-opt & fs-verity files..."
for f in \
  /system/framework/boot-framework.vdex \
  /system/framework/boot-framework.vdex.fsv_meta \
  /system/framework/framework.jar.fsv_meta \
  /system/framework/services.jar.fsv_meta \
  /system/framework/arm64/boot-framework.art \
  /system/framework/arm64/boot-framework.oat \
  /system/framework/arm64/boot-framework.vdex \
  /system/framework/arm/boot-framework.art \
  /system/framework/arm/boot-framework.oat \
  /system/framework/arm/boot-framework.vdex \
  /system/framework/oat/arm64/services.art \
  /system/framework/oat/arm64/services.odex \
  /system/framework/oat/arm64/services.vdex \
  /system/framework/oat/arm/services.art \
  /system/framework/oat/arm/services.odex \
  /system/framework/oat/arm/services.vdex
do
  hide_stock_file "$f"
done

for f in \
  /system/framework/arm64/boot-framework.*.fsv_meta \
  /system/framework/arm/boot-framework.*.fsv_meta \
  /system/framework/oat/arm64/services.*.fsv_meta \
  /system/framework/oat/arm/services.*.fsv_meta
do
  [ -e "$f" ] && hide_stock_file "$f"
done

# Register libpif_propvirt.so in public.libraries.txt if needed
if [ -f "$MODPATH/system/lib64/libpif_propvirt.so" ] || [ -f "$MODPATH/system/lib/libpif_propvirt.so" ]; then
  if [ ! -f "$MODPATH/system/etc/public.libraries.txt" ] && [ -f /system/etc/public.libraries.txt ]; then
    if ! grep -qx "libpif_propvirt.so" /system/etc/public.libraries.txt 2>/dev/null; then
      mkdir -p "$MODPATH/system/etc"
      cp -f /system/etc/public.libraries.txt "$MODPATH/system/etc/public.libraries.txt"
      printf '\nlibpif_propvirt.so\n' >> "$MODPATH/system/etc/public.libraries.txt"
      ui_print "- Added libpif_propvirt.so to public.libraries.txt"
    fi
  fi
fi

ui_print "- Clearing ART dalvik-cache & package_cache..."
rm -rf /data/dalvik-cache/arm64/*framework* \
       /data/dalvik-cache/arm64/*services* \
       /data/dalvik-cache/arm/*framework* \
       /data/dalvik-cache/arm/*services* \
       /data/system/package_cache/* 2>/dev/null

ui_print "- Setting permissions..."
set_perm_recursive "$MODPATH" 0 0 0755 0644
[ -d "$MODPATH/tools" ] && set_perm_recursive "$MODPATH/tools" 0 0 0755 0755
[ -f "$MODPATH/post-fs-data.sh" ] && set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
[ -f "$MODPATH/service.sh" ] && set_perm "$MODPATH/service.sh" 0 0 0755
[ -f "$MODPATH/uninstall.sh" ] && set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -f "$MODPATH/system/lib64/libpif_propvirt.so" ] && set_perm "$MODPATH/system/lib64/libpif_propvirt.so" 0 0 0644 u:object_r:system_lib_file:s0
[ -f "$MODPATH/system/lib/libpif_propvirt.so" ] && set_perm "$MODPATH/system/lib/libpif_propvirt.so" 0 0 0644 u:object_r:system_lib_file:s0

ui_print "- Done! Reboot to activate NishTools."
"""

POST_FS_DATA_SH = r"""#!/system/bin/sh
MODDIR="${0%/*}"

# Prefer bundled resetprop (matches pif_init_props.sh flags), fallback to root manager's resetprop
RESETPROP=""
for bin in \
  "$MODDIR/tools/resetprop" \
  /data/adb/ksu/bin/resetprop \
  /data/adb/ap/bin/resetprop \
  /data/adb/magisk/resetprop \
  "$(command -v resetprop 2>/dev/null)"
do
  if [ -n "$bin" ] && [ -x "$bin" ]; then
    RESETPROP="$bin"
    break
  fi
done

export RESETPROP
export PATH="$MODDIR/tools:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:$PATH"

if [ -f "$MODDIR/tools/pif_init_props.sh" ]; then
  sh "$MODDIR/tools/pif_init_props.sh" >/dev/null 2>&1
fi
"""

UNINSTALL_SH = r"""#!/system/bin/sh
rm -rf /data/dalvik-cache/arm64/*framework* \
       /data/dalvik-cache/arm64/*services* \
       /data/dalvik-cache/arm/*framework* \
       /data/dalvik-cache/arm/*services* \
       /data/system/package_cache/* 2>/dev/null
"""


def write_zip_entry(zout: zipfile.ZipFile, arc: str, data: bytes, mode: int = 0o644, compress: int = zipfile.ZIP_DEFLATED):
    zi = zipfile.ZipInfo(arc, date_time=(2009, 1, 1, 0, 0, 0))
    zi.compress_type = compress
    zi.external_attr = (0o100000 | mode) << 16
    zout.writestr(zi, data)


def build_module_from_release_zip(
    release_zip: pathlib.Path,
    module_out: pathlib.Path,
    api: str,
    device: str,
    version: str,
    version_code: str,
    keep_system_bin: bool,
) -> None:
    module_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = module_out.with_suffix(module_out.suffix + ".tmp")

    desc_extra = []
    if device:
        desc_extra.append(device)
    if api:
        desc_extra.append(f"API {api}")
    suffix = f" ({', '.join(desc_extra)})" if desc_extra else ""
    ver_label = f"{version}-{device}" if device else version

    module_prop = (
        "id=nishtools\n"
        "name=NishTools\n"
        f"version={ver_label}\n"
        f"versionCode={version_code}\n"
        "author=NishTools\n"
        f"description=PIF, Hardware Keybox, Soft Reboot & HMA-OSS module for Magisk/KSU/APatch/FolkPatch{suffix}.\n"
    )
    customize_sh = (
        CUSTOMIZE_SH
        .replace("__MODULE_API__", api)
        .replace("__MODULE_DEVICE__", device)
    )

    moved_to_tools = {
        "system/bin/resetprop": ("tools/resetprop", 0o755),
        "system/bin/pif_init_props.sh": ("tools/pif_init_props.sh", 0o755),
    }
    skip_in_system = {
        "system/etc/init/pif_init_props.rc",
        "system/etc/selinux/plat_sepolicy.cil",
        "system/etc/selinux/plat_file_contexts",
        "system/etc/selinux/plat_sepolicy_and_mapping.sha256",
    }

    has_init_script = False
    with zipfile.ZipFile(release_zip, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
        write_zip_entry(zout, "META-INF/com/google/android/update-binary", UPDATE_BINARY.encode("utf-8"), 0o755)
        write_zip_entry(zout, "META-INF/com/google/android/updater-script", UPDATER_SCRIPT.encode("utf-8"), 0o644)
        write_zip_entry(zout, "module.prop", module_prop.encode("utf-8"), 0o644)
        write_zip_entry(zout, "customize.sh", customize_sh.encode("utf-8"), 0o755)
        write_zip_entry(zout, "post-fs-data.sh", POST_FS_DATA_SH.encode("utf-8"), 0o755)
        write_zip_entry(zout, "uninstall.sh", UNINSTALL_SH.encode("utf-8"), 0o755)

        for info in zin.infolist():
            name = info.filename
            if info.is_dir():
                continue

            if not keep_system_bin and name in moved_to_tools:
                dst_arc, dst_mode = moved_to_tools[name]
                data = zin.read(name)
                if name.endswith("pif_init_props.sh"):
                    has_init_script = True
                    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
                    text = text.replace("/system/bin/resetprop", "${RESETPROP:-resetprop}")
                    data = text.encode("utf-8")
                write_zip_entry(zout, dst_arc, data, dst_mode)
                continue

            if not keep_system_bin and name in skip_in_system:
                continue

            if not name.startswith("system/"):
                continue

            data = zin.read(name)
            # Keep JAR/APK uncompressed or deflated cleanly; standard DEFLATED is fine inside module zip
            # (customize.sh extracts the already-zipaligned framework.jar & services.jar intact)
            mode = 0o755 if name.startswith("system/bin/") else 0o644
            write_zip_entry(zout, name, data, mode)

        # Fallback if init_patch/pif_init_props.sh exists when system/bin/pif_init_props.sh was absent
        if not keep_system_bin and not has_init_script and "init_patch/pif_init_props.sh" in zin.namelist():
            text = zin.read("init_patch/pif_init_props.sh").decode("utf-8", errors="replace").replace("\r\n", "\n")
            text = text.replace("/system/bin/resetprop", "${RESETPROP:-resetprop}")
            write_zip_entry(zout, "tools/pif_init_props.sh", text.encode("utf-8"), 0o755)

    os.replace(tmp_out, module_out)
    with zipfile.ZipFile(module_out, "r") as z:
        bad = z.testzip()
        if bad is not None:
            raise RuntimeError(f"Corrupt module ZIP entry: {bad}")
        print(f"[ok] module ready: {module_out} ({module_out.stat().st_size} bytes, {len(z.infolist())} entries)")


def main() -> None:
    ap = argparse.ArgumentParser(description="Build Magisk/KSU/APatch/FolkPatch module for NishTools")
    ap.add_argument("--from-zip", default="", help="Existing NishTools release ZIP to convert directly")
    ap.add_argument("--framework-in", default="", help="Stock framework.jar (if patching from scratch)")
    ap.add_argument("--services-in", default="", help="Stock services.jar (if patching from scratch)")
    ap.add_argument("--api", default="", help="Target Android SDK/API level (e.g. 33, 34, 35, 36, 37)")
    ap.add_argument("--device", default="", help="Device/ROM label for module.prop (e.g. munch_OS2.0.211)")
    ap.add_argument("--version", default="v1.2", help="Module version string")
    ap.add_argument("--version-code", default="120", help="Module versionCode")
    ap.add_argument("--keep-system-bin", action="store_true", help="Keep resetprop/init scripts under system/bin")
    ap.add_argument("--module-out", required=True, help="Output flashable module ZIP path")
    args = ap.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent

    if args.from_zip:
        rel_zip = pathlib.Path(args.from_zip)
        if not rel_zip.is_file():
            raise FileNotFoundError(f"Release ZIP not found: {rel_zip}")
        build_module_from_release_zip(
            rel_zip,
            pathlib.Path(args.module_out),
            args.api,
            args.device,
            args.version,
            args.version_code,
            args.keep_system_bin,
        )
        return

    if not args.framework_in or not args.services_in:
        ap.error("Provide either --from-zip OR both --framework-in and --services-in")

    api = args.api or "36"
    with tempfile.TemporaryDirectory(prefix="nishtools_mod_", ignore_cleanup_errors=True) as tmp:
        tmp_rel = pathlib.Path(tmp) / "release.zip"
        cmd = [
            sys.executable,
            str(repo_root / "scripts" / "package_release.py"),
            "--framework-in", args.framework_in,
            "--services-in", args.services_in,
            "--api", api,
            "--zip-out", str(tmp_rel),
        ]
        print("+", " ".join(cmd))
        subprocess.run(cmd, check=True)
        build_module_from_release_zip(
            tmp_rel,
            pathlib.Path(args.module_out),
            api,
            args.device,
            args.version,
            args.version_code,
            args.keep_system_bin,
        )


if __name__ == "__main__":
    main()
