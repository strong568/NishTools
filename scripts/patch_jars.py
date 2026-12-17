#!/usr/bin/env python3
"""
Universal surgical patcher for Android SDK 33-37 (AOSP / OPlus / HyperOS A13-A17)
framework.jar and services.jar with:
  1. Instrumentation.newApplication -> PropImitationHooks.setProps(Context)
  2. ApplicationPackageManager.hasSystemFeature -> PropImitationHooks.overrideSystemFeature(name)
  3. KeyStore2 / KeyStoreSecurityLevel / AndroidKeyStoreSpi -> KeyboxImitationHooks
  4. ActivityManagerService.onTransact -> PifSystemService.handleTransact
  5. ComputerEngine, PermissionManagerService, BroadcastHelper, BroadcastProcessQueue,
     BroadcastQueue, BroadcastController, UsageStatsService$BinderService,
     AccessibilityManagerService, ActivityStarter -> HmaSystemService
Plus appends extra framework and services DEX payloads uncompressed (ZIP_STORED).
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

DIR_SEP = r"(?:\.(?:line|local|end local|restart local)[^\n]*\n\s*)*"


def run_tool(cp, main_class, args):
    cmd = ["java", "-cp", cp, main_class] + args
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    combined = (res.stderr or "") + (res.stdout or "")
    if res.returncode != 0 or any(
        k in combined
        for k in ("Exception", "missing ", "mismatched ", "Invalid register", "Error occurred")
    ):
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}")
    if res.stderr:
        print(res.stderr.strip())
    return res.stdout


def dex_class_descriptors(dex_bytes):
    """Return the set of class descriptors defined inside a single DEX file."""
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return set()
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    def read_uleb128(pos):
        val = 0
        shift = 0
        while True:
            b = dex_bytes[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7

    def get_string(str_idx):
        str_off = struct.unpack_from("<I", dex_bytes, string_ids_off + str_idx * 4)[0]
        _, p = read_uleb128(str_off)
        end = dex_bytes.find(b"\x00", p)
        if end < 0:
            return ""
        return dex_bytes[p:end].decode("utf-8", errors="replace")

    out = set()
    for i in range(class_defs_size):
        type_idx = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32)[0]
        if type_idx < type_ids_size:
            desc_str_idx = struct.unpack_from("<I", dex_bytes, type_ids_off + type_idx * 4)[0]
            if desc_str_idx < string_ids_size:
                out.add(get_string(desc_str_idx))
    return out


def find_dex_map(jar_path, required_classes, optional_classes=None):
    """Locate which classesN.dex inside a JAR defines each required DEX descriptor."""
    optional_classes = set(optional_classes or ())
    mapping = {}
    with zipfile.ZipFile(jar_path, "r") as z:
        dex_names = sorted(
            [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)],
            key=lambda s: (0 if s == "classes.dex" else int(s[7:-4])),
        )
        for dex_name in dex_names:
            descs = dex_class_descriptors(z.read(dex_name))
            for cls in required_classes:
                if cls in descs and cls not in mapping:
                    mapping[cls] = dex_name
        next_dex = f"classes{len(dex_names) + 1}.dex"
    missing = [c for c in required_classes if c not in mapping and c not in optional_classes]
    if missing:
        raise RuntimeError(f"Could not locate classes in {jar_path}: {missing}")
    return mapping, next_dex


def _get_locals_count(block):
    m = re.search(r"\.locals (\d+)", block)
    if not m:
        raise RuntimeError("Could not find .locals directive in method block")
    return int(m.group(1))


def _bump_locals(block, min_locals):
    m = re.search(r"(\.locals )(\d+)", block)
    if not m:
        raise RuntimeError("Could not find .locals directive in method block")
    cur = int(m.group(2))
    if cur >= min_locals:
        return block
    return block[:m.start(2)] + str(min_locals) + block[m.end(2):]


def _alloc_scratch_reg(block, fallback="v1"):
    cur = _get_locals_count(block)
    if cur < 15:
        return _bump_locals(block, cur + 1), f"v{cur}"
    return block, fallback


def find_first_instruction_pos(block):
    pos = 0
    in_annotation = False
    for line in block.splitlines(keepends=True):
        stripped = line.strip()
        if pos == 0:
            pos += len(line)
            continue
        if in_annotation:
            pos += len(line)
            if stripped == ".end annotation":
                in_annotation = False
            continue
        if stripped.startswith(".annotation"):
            in_annotation = True
            pos += len(line)
            continue
        if not stripped or stripped.startswith(".") or stripped.startswith("#"):
            pos += len(line)
            continue
        return pos
    raise RuntimeError("No instruction found in method block")


def _patch_method(text, method_sig, patch_fn):
    idx = text.find(method_sig)
    if idx < 0:
        raise RuntimeError(f"Could not locate {method_sig}")
    end = text.find(".end method", idx)
    if end < 0:
        raise RuntimeError(f"Could not locate .end method for {method_sig}")
    patched_block = patch_fn(text[idx:end])
    return text[:idx] + patched_block + text[end:]


def _patch_method_regex(text, pattern, patch_fn, hint_name=""):
    m = re.search(pattern, text)
    if not m:
        hints = re.findall(rf"\.method [^\n]*{re.escape(hint_name)}[^\n]*", text) if hint_name else []
        raise RuntimeError(f"Could not locate method /{pattern}/. Found: {hints[:10]}")
    idx = m.start()
    end = text.find(".end method", idx)
    if end < 0:
        raise RuntimeError(f"Could not locate .end method for {m.group(0)}")
    patched_block = patch_fn(text[idx:end])
    return text[:idx] + patched_block + text[end:]


def patch_instrumentation(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->setProps" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    pat1 = re.compile(
        r"(\.method public static (?:whitelist )?newApplication\(Ljava/lang/Class;Landroid/content/Context;\)Landroid/app/Application;.*?\.locals \d+[^\n]*\n(?:[ \t]*\.(?:param|annotation|end annotation|line|local|prologue)[^\n]*\n)*)",
        re.DOTALL,
    )
    m1 = pat1.search(text)
    if not m1:
        raise RuntimeError("Could not locate static Instrumentation.newApplication(Class, Context)")
    method1_start = m1.start()
    method1_end = text.find(".end method", method1_start)
    block1 = text[method1_start:method1_end]
    target1 = "    invoke-virtual {p0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;"
    if target1 not in block1:
        raise RuntimeError("Unexpected body in static Instrumentation.newApplication")
    hook1 = "    invoke-static/range {p1 .. p1}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block1 = block1.replace(target1, hook1 + target1, 1)
    text = text[:method1_start] + block1 + text[method1_end:]

    m2 = re.search(
        r"\.method public (?:whitelist )?newApplication\(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Context;\)Landroid/app/Application;",
        text,
    )
    if not m2:
        raise RuntimeError("Could not locate Instrumentation.newApplication(ClassLoader, String, Context)")
    idx2 = m2.start()
    method2_end = text.find(".end method", idx2)
    block2 = text[idx2:method2_end]
    target2 = "    invoke-virtual {p3}, Landroid/content/Context;->getPackageName()Ljava/lang/String;"
    if target2 not in block2:
        raise RuntimeError("Unexpected body in Instrumentation.newApplication(ClassLoader, ...)")
    hook2 = "    invoke-static/range {p3 .. p3}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block2 = block2.replace(target2, hook2 + target2, 1)
    text = text[:idx2] + block2 + text[method2_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_keystore2(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onDeleteKey" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. getKeyEntry: wrap handleRemoteExceptionWithRetry in try/catch for broken-TEE cache fallback
    m = re.search(
        r"\.method public (?:blacklist )?getKeyEntry\(Landroid/system/keystore2/KeyDescriptor;\)Landroid/system/keystore2/KeyEntryResponse;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate KeyStore2.getKeyEntry")
    idx = m.start()
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 2)

    call_m = re.search(
        rf"    (invoke-(?:virtual|direct)) \{{p0, (v\d+|p\d+)\}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
        rf"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+{DIR_SEP}"
        rf"move-result-object (v\d+)\s+{DIR_SEP}"
        rf"check-cast \3, Landroid/system/keystore2/KeyEntryResponse;\s+{DIR_SEP}"
        rf"return-object \3",
        block,
    )
    if not call_m:
        raise RuntimeError(f"Unexpected body in KeyStore2.getKeyEntry:\n{block}")
    inv_op, req_reg = call_m.group(1), call_m.group(2)
    replacement = (
        f"    :try_start_pif_get\n"
        f"    {inv_op} {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
        f"(Landroid/security/KeyStore2$CheckedRemoteRequest;)Ljava/lang/Object;\n\n"
        f"    move-result-object v0\n\n"
        f"    check-cast v0, Landroid/system/keystore2/KeyEntryResponse;\n"
        f"    :try_end_pif_get\n"
        f"    .catch Ljava/lang/Throwable; {{:try_start_pif_get .. :try_end_pif_get}} :catch_pif_get\n\n"
        f"    const/4 v1, 0x0\n\n"
        f"    goto :goto_pif_after_get\n\n"
        f"    :catch_pif_get\n"
        f"    move-exception v1\n\n"
        f"    const/4 v0, 0x0\n\n"
        f"    :goto_pif_after_get\n"
        f"    invoke-static {{p1, v0, v1}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGetKeyEntry"
        f"(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyEntryResponse;Ljava/lang/Throwable;)"
        f"Landroid/system/keystore2/KeyEntryResponse;\n\n"
        f"    move-result-object v0\n\n"
        f"    return-object v0"
    )
    block = block[:call_m.start()] + replacement + block[call_m.end():]
    text = text[:idx] + block + text[end:]

    # 2. deleteKey & delete: evict broken-TEE cache and swallow KEY_NOT_FOUND for synthetic entries
    for meth_pat, label_sfx in [
        (r"\.method public (?:blacklist )?deleteKey\(Landroid/system/keystore2/KeyDescriptor;\)V", "delkey"),
        (r"\.method (?:blacklist )?delete\(Landroid/system/keystore2/KeyDescriptor;\)V", "del"),
    ]:
        dm = re.search(meth_pat, text)
        if not dm:
            continue
        d_idx = dm.start()
        d_end = text.find(".end method", d_idx)
        d_block = _bump_locals(text[d_idx:d_end], 2)
        d_call = re.search(
            rf"    (invoke-(?:virtual|direct)) \{{p0, (v\d+|p\d+)\}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            rf"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+{DIR_SEP}"
            rf"return-void",
            d_block,
        )
        if not d_call:
            raise RuntimeError(f"Unexpected body in KeyStore2.{label_sfx}:\n{d_block}")
        d_inv_op, req_reg = d_call.group(1), d_call.group(2)
        d_rep = (
            f"    invoke-static {{p1}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onDeleteKey"
            f"(Landroid/system/keystore2/KeyDescriptor;)Z\n\n"
            f"    move-result v1\n\n"
            f"    :try_start_pif_{label_sfx}\n"
            f"    {d_inv_op} {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            f"(Landroid/security/KeyStore2$CheckedRemoteRequest;)Ljava/lang/Object;\n"
            f"    :try_end_pif_{label_sfx}\n"
            f"    .catch Landroid/security/KeyStoreException; {{:try_start_pif_{label_sfx} .. :try_start_pif_{label_sfx}}} :catch_pif_{label_sfx}\n\n"
            f"    return-void\n\n"
            f"    :catch_pif_{label_sfx}\n"
            f"    move-exception v0\n\n"
            f"    invoke-static {{v1, v0}}, Lcom/android/internal/pif/KeyboxImitationHooks;->shouldSwallowDeleteError"
            f"(ZLandroid/security/KeyStoreException;)Z\n\n"
            f"    move-result v1\n\n"
            f"    if-nez v1, :cond_pif_{label_sfx}_ok\n\n"
            f"    throw v0\n\n"
            f"    :cond_pif_{label_sfx}_ok\n"
            f"    return-void"
        )
        d_block = d_block[:d_call.start()] + d_rep + d_block[d_call.end():]
        text = text[:d_idx] + d_block + text[d_end:]

    # 3. lambda$getSecurityLevel: record requested security level (TEE=1 / StrongBox=2) per binder
    gm = re.search(
        r"\.method static synthetic (?:blacklist )?lambda\$getSecurityLevel\$\d+\(ILandroid/system/keystore2/IKeystoreService;\)Landroid/security/KeyStoreSecurityLevel;",
        text,
    )
    if gm:
        g_idx = gm.start()
        g_end = text.find(".end method", g_idx)
        g_block = text[g_idx:g_end]
        g_call = re.search(
            rf"(invoke-interface \{{p1, p0\}}, Landroid/system/keystore2/IKeystoreService;->getSecurityLevel"
            rf"\(I\)Landroid/system/keystore2/IKeystoreSecurityLevel;\s+{DIR_SEP}move-result-object (v\d+))",
            g_block,
        )
        if g_call:
            b_reg = g_call.group(2)
            g_hook = (
                f"\n\n    invoke-static {{p0, {b_reg}}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGetSecurityLevel"
                f"(ILandroid/system/keystore2/IKeystoreSecurityLevel;)V"
            )
            g_block = g_block[:g_call.end()] + g_hook + g_block[g_call.end():]
            text = text[:g_idx] + g_block + text[g_end:]
            print("  [patched] KeyStore2.lambda$getSecurityLevel (onGetSecurityLevel)")
        else:
            print("  [warn] KeyStore2.lambda$getSecurityLevel body did not match")
    else:
        print("  [warn] KeyStore2.lambda$getSecurityLevel not found")

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_keystore_security_level(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->afterGenerateKey" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. generateKey: pre-check + try/catch hardware + broken-TEE fallback (preserves invoke-direct/invoke-virtual)
    m_sig = re.search(
        r"\.method public (?:blacklist )?generateKey\(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;I\[B\)Landroid/system/keystore2/KeyMetadata;",
        text,
    )
    if not m_sig:
        raise RuntimeError("Could not locate KeyStoreSecurityLevel.generateKey")
    idx = m_sig.start()
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 7)

    m = re.search(
        rf"    (invoke-(?:virtual|direct)) \{{p0, (v\d+)\}}, Landroid/security/KeyStoreSecurityLevel;->(retryBusyException|handleExceptions)"
        rf"\(Landroid/security/CheckedRemoteRequest;\)Ljava/lang/Object;\s+{DIR_SEP}"
        rf"move-result-object (v\d+|p\d+)\s+{DIR_SEP}"
        rf"check-cast \4, Landroid/system/keystore2/KeyMetadata;\s+{DIR_SEP}"
        rf"return-object \4",
        block,
    )
    if not m:
        raise RuntimeError(f"Unexpected body in KeyStoreSecurityLevel.generateKey:\n{block}")
    inv_op, lambda_reg, helper_name = m.group(1), m.group(2), m.group(3)
    replacement = (
        f"    iget-object v1, p0, Landroid/security/KeyStoreSecurityLevel;->mSecurityLevel:Landroid/system/keystore2/IKeystoreSecurityLevel;\n\n"
        f"    invoke-static {{v1, p1, p3}}, Lcom/android/internal/pif/KeyboxImitationHooks;->beforeGenerateKey"
        f"(Landroid/system/keystore2/IKeystoreSecurityLevel;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;)"
        f"Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    move-result-object v3\n\n"
        f"    if-eqz v3, :cond_pif_hw_gen\n\n"
        f"    return-object v3\n\n"
        f"    :cond_pif_hw_gen\n"
        f"    :try_start_pif_gen\n"
        f"    {inv_op} {{p0, {lambda_reg}}}, Landroid/security/KeyStoreSecurityLevel;->{helper_name}"
        f"(Landroid/security/CheckedRemoteRequest;)Ljava/lang/Object;\n\n"
        f"    move-result-object v3\n\n"
        f"    check-cast v3, Landroid/system/keystore2/KeyMetadata;\n"
        f"    :try_end_pif_gen\n"
        f"    .catch Ljava/lang/Throwable; {{:try_start_pif_gen .. :try_end_pif_gen}} :catch_pif_gen\n\n"
        f"    const/4 v5, 0x0\n\n"
        f"    goto :goto_pif_after_gen\n\n"
        f"    :catch_pif_gen\n"
        f"    move-exception v5\n\n"
        f"    const/4 v3, 0x0\n\n"
        f"    :goto_pif_after_gen\n"
        f"    invoke-static {{v1, p1, p3, v3, v5}}, Lcom/android/internal/pif/KeyboxImitationHooks;->afterGenerateKey"
        f"(Landroid/system/keystore2/IKeystoreSecurityLevel;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;"
        f"Landroid/system/keystore2/KeyMetadata;Ljava/lang/Throwable;)Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    move-result-object v3\n\n"
        f"    return-object v3"
    )
    block = block[:m.start()] + replacement + block[m.end():]
    text = text[:idx] + block + text[end:]

    # 2. createOperation: serve local software signing operation for broken-TEE cached keys
    m_op = re.search(
        r"\.method public (?:blacklist )?createOperation\(Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;\)Landroid/security/KeyStoreOperation;",
        text,
    )
    if not m_op:
        raise RuntimeError("Could not locate KeyStoreSecurityLevel.createOperation")
    op_idx = m_op.start()
    op_end = text.find(".end method", op_idx)
    op_block = _bump_locals(text[op_idx:op_end], 2)
    op_anchor = "    invoke-static {}, Landroid/os/StrictMode;->noteDiskWrite()V"
    op_hook = (
        "    move-object/from16 v0, p1\n\n"
        "    move-object/from16 v1, p2\n\n"
        "    invoke-static {v0, v1}, Lcom/android/internal/pif/KeyboxImitationHooks;->onCreateOperation"
        "(Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;)Landroid/security/KeyStoreOperation;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_hw_op\n\n"
        "    return-object v0\n\n"
        "    :cond_pif_hw_op\n"
    )
    if op_anchor in op_block:
        op_block = op_block.replace(op_anchor, op_anchor + "\n\n" + op_hook.rstrip("\n"), 1)
    else:
        ins = find_first_instruction_pos(op_block)
        op_block = op_block[:ins] + op_hook + op_block[ins:]
    text = text[:op_idx] + op_block + text[op_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_android_keystore_spi(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api )*engineGetCertificateChain\(Ljava/lang/String;\)\[Ljava/security/cert/Certificate;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate AndroidKeyStoreSpi.engineGetCertificateChain")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    target = "    invoke-direct {p0, p1}, Landroid/security/keystore2/AndroidKeyStoreSpi;->getKeyMetadata(Ljava/lang/String;)Landroid/system/keystore2/KeyEntryResponse;"
    if target not in block:
        raise RuntimeError("Unexpected body in AndroidKeyStoreSpi.engineGetCertificateChain")
    hook = "    invoke-static {}, Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain()V\n\n"
    block = block.replace(target, hook + target, 1)
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_application_package_manager(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api |blacklist )*hasSystemFeature\(Ljava/lang/String;I\)Z",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate ApplicationPackageManager.hasSystemFeature(String, int)")
    idx = m.start()
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 2)
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    invoke-static/range {p1 .. p1}, Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature"
        "(Ljava/lang/String;)Ljava/lang/Boolean;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_feat\n\n"
        "    invoke-virtual {v0}, Ljava/lang/Boolean;->booleanValue()Z\n\n"
        "    move-result v1\n\n"
        "    return v1\n\n"
        "    :cond_pif_feat\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_activity_manager_service(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/PifSystemService;->handleTransact" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    sig = ".method public onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"
    idx = text.find(sig)
    if idx < 0:
        raise RuntimeError("Could not locate ActivityManagerService.onTransact")
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 4)
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    const v0, 0x50494601\n\n"
        "    move/from16 v1, p1\n\n"
        "    if-ne v1, v0, :cond_pif_skip\n\n"
        "    move-object/from16 v0, p0\n\n"
        "    iget-object v1, v0, Lcom/android/server/am/ActivityManagerService;->mContext:Landroid/content/Context;\n\n"
        "    move-object/from16 v2, p2\n\n"
        "    move-object/from16 v3, p3\n\n"
        "    invoke-static {v0, v1, v2, v3}, Lcom/android/server/pif/PifSystemService;->handleTransact"
        "(Ljava/lang/Object;Landroid/content/Context;Landroid/os/Parcel;Landroid/os/Parcel;)Z\n\n"
        "    move-result v0\n\n"
        "    if-eqz v0, :cond_pif_skip\n\n"
        "    const/4 v0, 0x1\n\n"
        "    return v0\n\n"
        "    :cond_pif_skip\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_computer_engine_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_should_filter(block):
        pattern = re.compile(
            rf"invoke-(?:virtual|direct) \{{(v\d+|p0), (v\d+|p\d+), (v\d+|p\d+)\}}, Lcom/android/server/pm/ComputerEngine;->isCallerSameApp\(Ljava/lang/String;I\)Z\s+{DIR_SEP}"
            rf"move-result (v\d+)\s+{DIR_SEP}"
            rf"if-eqz \4, (:cond_[A-Za-z0-9_]+)\s+{DIR_SEP}(?:const/4 v\d+, 0x0\s+{DIR_SEP})?return v\d+\s+{DIR_SEP}\5\b"
        )
        m = pattern.search(block)
        if not m:
            pos = block.find("isCallerSameApp")
            ctx = block[max(0, pos - 300):pos + 600] if pos >= 0 else block[:1500]
            raise RuntimeError(f"Could not locate isCallerSameApp anchor in shouldFilterApplication:\n{ctx}")
        this_reg, uid_reg, res_reg = m.group(1), m.group(3), m.group(4)
        hook = (
            f"\n\n    move-object/from16 {res_reg}, p1\n\n"
            f"    invoke-interface {{{res_reg}}}, Lcom/android/server/pm/pkg/PackageStateInternal;->getPackageName()Ljava/lang/String;\n\n"
            f"    move-result-object {res_reg}\n\n"
            f"    invoke-static {{{this_reg}, {uid_reg}, {res_reg}}}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            f"(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            f"    move-result {res_reg}\n\n"
            f"    if-eqz {res_reg}, :cond_pif_hma_allow\n\n"
            f"    const/4 {res_reg}, 0x1\n\n"
            f"    return {res_reg}\n\n"
            f"    :cond_pif_hma_allow\n"
        )
        return block[:m.end()] + hook + block[m.end():]

    def hook_check_uid_perm(block):
        block = _bump_locals(block, 3)
        insert_pos = find_first_instruction_pos(block)
        hook = (
            "    move-object/from16 v0, p0\n\n"
            "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v1\n\n"
            "    move/from16 v2, p2\n\n"
            "    invoke-static {v0, v1, v2}, Lcom/android/server/pif/HmaSystemService;->shouldHideUid"
            "(Ljava/lang/Object;II)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_uid_perm_ok\n\n"
            "    const/4 v0, -0x1\n\n"
            "    return v0\n\n"
            "    :cond_pif_uid_perm_ok\n"
        )
        return block[:insert_pos] + hook + block[insert_pos:]

    def hook_perms(block):
        if "IPackageManagerServiceExt" not in block:
            return block
        pattern = re.compile(
            rf"invoke-interface \{{v0, v1, p1\}}, Lcom/android/server/pm/IPackageManagerServiceExt;->shouldFilterPackageHoldingPermissions"
            rf"\(Ljava/lang/String;\[Ljava/lang/String;\)Z\s+{DIR_SEP}"
            rf"move-result v0\s+{DIR_SEP}"
            rf"if-eqz v0, (:cond_[A-Za-z0-9_]+)\s+{DIR_SEP}(goto(?:/16|/32)? :[A-Za-z0-9_]+)\s+{DIR_SEP}\1\b"
        )
        m = pattern.search(block)
        if not m:
            return block
        loop_goto = m.group(2)
        hook = (
            "\n\n    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v0\n\n"
            "    invoke-static {p0, v0, v1}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_hma_perm_ok\n\n"
            f"    {loop_goto}\n\n"
            "    :cond_pif_hma_perm_ok\n"
        )
        return block[:m.end()] + hook + block[m.end():]

    def hook_install_source(block):
        block = _bump_locals(block, 4)
        pattern = re.compile(
            rf"(invoke-interface \{{v\d+\}}, Lcom/android/server/pm/pkg/PackageStateInternal;->getInstallSource\(\)"
            rf"Lcom/android/server/pm/InstallSource;\s+{DIR_SEP}move-result-object (v\d+)\s+{DIR_SEP})"
            rf"(return-object \2)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError(f"Could not locate getInstallSource return anchor:\n{block}")
        src_reg = m.group(2)
        hook = (
            f"move-object/from16 v3, {src_reg}\n\n"
            f"    if-eqz v3, :cond_pif_keep_src\n\n"
            f"    move-object/from16 v0, p0\n\n"
            f"    move/from16 v1, p2\n\n"
            f"    move-object/from16 v2, p1\n\n"
            f"    invoke-static {{v0, v1, v2, v3}}, Lcom/android/server/pif/HmaSystemService;->spoofInstallSource"
            f"(Ljava/lang/Object;ILjava/lang/String;Lcom/android/server/pm/InstallSource;)Lcom/android/server/pm/InstallSource;\n\n"
            f"    move-result-object v3\n\n"
            f"    :cond_pif_keep_src\n"
            f"    return-object v3"
        )
        return block[:m.start(3)] + hook + block[m.end(3):]

    def hook_service_filter(block):
        pat_a = re.compile(
            rf"(invoke-interface \{{(v\d+|p\d+), (v\d+)\}}, Ljava/util/List;->get\(I\)Ljava/lang/Object;\s+{DIR_SEP}"
            rf"move-result-object v\d+\s+{DIR_SEP}"
            rf"(?:move-object(?:/from16)? v\d+, v\d+\s+{DIR_SEP})?"
            rf"check-cast (v\d+), Landroid/content/pm/ResolveInfo;.*?"
            rf"invoke-interface/range \{{v(\d+) \.\. v\d+\}}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            rf"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+{DIR_SEP}"
            rf"move-result (v\d+)\s+{DIR_SEP}"
            rf"if-nez \6, :cond_[A-Za-z0-9_]+\s+{DIR_SEP})"
            rf"(goto(?:/16|/32)? :[A-Za-z0-9_]+)",
            re.DOTALL,
        )
        m = pat_a.search(block)
        if m:
            list_reg, idx_reg, info_reg, range_base, tmp_reg = (
                m.group(2), m.group(3), m.group(4), int(m.group(5)), m.group(6)
            )
            snap_reg, uid_reg = f"v{range_base + 1}", f"v{range_base + 2}"
            hook = (
                f"iget-object {tmp_reg}, {info_reg}, Landroid/content/pm/ResolveInfo;->serviceInfo:Landroid/content/pm/ServiceInfo;\n\n"
                f"    iget-object {tmp_reg}, {tmp_reg}, Landroid/content/pm/ServiceInfo;->packageName:Ljava/lang/String;\n\n"
                f"    invoke-static {{{snap_reg}, {uid_reg}, {tmp_reg}}}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
                f"(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
                f"    move-result {tmp_reg}\n\n"
                f"    if-eqz {tmp_reg}, :cond_pif_srv_keep\n\n"
                f"    invoke-interface {{{list_reg}, {idx_reg}}}, Ljava/util/List;->remove(I)Ljava/lang/Object;\n\n"
                f"    :cond_pif_srv_keep\n    "
            )
            return block[:m.start(7)] + hook + block[m.start(7):]

        pat_b = re.compile(
            rf"(invoke-interface \{{(v\d+|p\d+), (v\d+)\}}, Ljava/util/List;->get\(I\)Ljava/lang/Object;\s+{DIR_SEP}"
            rf"move-result-object v\d+\s+{DIR_SEP}"
            rf"(?:move-object(?:/from16)? v\d+, v\d+\s+{DIR_SEP})?"
            rf"check-cast (v\d+), Landroid/content/pm/ResolveInfo;.*?"
            rf"invoke-interface/range \{{v(\d+) \.\. v\d+\}}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            rf"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+{DIR_SEP}"
            rf"move-result (v\d+)\s+{DIR_SEP})"
            rf"(if-eqz \6, (:cond_[A-Za-z0-9_]+))",
            re.DOTALL,
        )
        m = pat_b.search(block)
        if not m:
            raise RuntimeError(f"Could not locate applyPostServiceResolutionFilter anchor:\n{block}")
        info_reg, range_base, tmp_reg, skip_lbl = m.group(4), int(m.group(5)), m.group(6), m.group(8)
        snap_reg, uid_reg = f"v{range_base + 1}", f"v{range_base + 2}"
        rep = (
            f"if-nez {tmp_reg}, :cond_pif_srv_rm\n\n"
            f"    iget-object {tmp_reg}, {info_reg}, Landroid/content/pm/ResolveInfo;->serviceInfo:Landroid/content/pm/ServiceInfo;\n\n"
            f"    iget-object {tmp_reg}, {tmp_reg}, Landroid/content/pm/ServiceInfo;->packageName:Ljava/lang/String;\n\n"
            f"    invoke-static {{{snap_reg}, {uid_reg}, {tmp_reg}}}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            f"(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            f"    move-result {tmp_reg}\n\n"
            f"    if-eqz {tmp_reg}, {skip_lbl}\n\n"
            f"    :cond_pif_srv_rm"
        )
        return block[:m.start(7)] + rep + block[m.end(7):]

    def hook_activity_filter(block):
        pattern = re.compile(
            rf"(invoke-virtual \{{(v\d+|p0), (v\d+), (v\d+)\}}, Lcom/android/server/pm/ComputerEngine;->getPackageStateInternal"
            rf"\(Ljava/lang/String;I\)Lcom/android/server/pm/pkg/PackageStateInternal;\s+{DIR_SEP}"
            rf"move-result-object v\d+\s+{DIR_SEP}"
            rf"(?:move-object(?:/from16)? v\d+, v\d+\s+{DIR_SEP})?)"
            rf"(if-nez (?:p5|v\d+), (:cond_[A-Za-z0-9_]+).*?"
            rf"invoke-interface/range \{{v(\d+) \.\. v\d+\}}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            rf"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+{DIR_SEP}"
            rf"move-result (v\d+)\s+{DIR_SEP}"
            rf"if-(nez|eqz) \8, (:cond_[A-Za-z0-9_]+))",
            re.DOTALL,
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError(f"Could not locate applyPostResolutionFilter anchor:\n{block}")
        snap_reg, pkg_reg, range_base, tmp_reg, jmp_op, jmp_lbl = (
            m.group(2), m.group(3), int(m.group(7)), m.group(8), m.group(9), m.group(10)
        )
        locals_cnt = _get_locals_count(block)
        m_uid = re.search(r"move(?:/from16)? (v\d+), p4\b", block[:m.start(5)])
        if m_uid:
            uid_reg = m_uid.group(1)
        elif locals_cnt + 4 <= 15:
            uid_reg = "p4"
        else:
            uid_reg = f"v{range_base + 2}"
            if uid_reg in (snap_reg, pkg_reg):
                raise RuntimeError(f"Could not find safe uid_reg in applyPostResolutionFilter:\n{block}")

        if jmp_op == "nez":
            remove_lbl = jmp_lbl
            hook = (
                f"move/from16 {tmp_reg}, p5\n\n"
                f"    invoke-static {{{snap_reg}, {uid_reg}, {pkg_reg}, {tmp_reg}}}, Lcom/android/server/pif/HmaSystemService;->shouldHideResolution"
                f"(Ljava/lang/Object;ILjava/lang/String;Z)Z\n\n"
                f"    move-result {tmp_reg}\n\n"
                f"    if-eqz {tmp_reg}, :cond_pif_act_keep\n\n"
                f"    goto {remove_lbl}\n\n"
                f"    :cond_pif_act_keep\n    "
            )
            return block[:m.start(5)] + hook + block[m.start(5):]
        else:
            hook = (
                f"\n\n    move/from16 {tmp_reg}, p5\n\n"
                f"    invoke-static {{{snap_reg}, {uid_reg}, {pkg_reg}, {tmp_reg}}}, Lcom/android/server/pif/HmaSystemService;->shouldHideResolution"
                f"(Ljava/lang/Object;ILjava/lang/String;Z)Z\n\n"
                f"    move-result {tmp_reg}\n\n"
                f"    if-eqz {tmp_reg}, :cond_pif_act_keep\n\n"
                f"    goto :cond_pif_act_rm\n\n"
                f"    :cond_pif_act_keep\n"
            )
            pos_after_if = m.end(5)
            return (
                block[:m.start(5)]
                + hook
                + block[m.start(5):pos_after_if]
                + "\n\n    :cond_pif_act_rm"
                + block[pos_after_if:]
            )

    def _patch_overload_with(src_text, sig_pat, required_substr, patch_fn, hint_name):
        for m in re.finditer(sig_pat, src_text):
            idx = m.start()
            end = src_text.find(".end method", idx)
            if end < 0:
                continue
            blk = src_text[idx:end]
            if required_substr in blk:
                return src_text[:idx] + patch_fn(blk) + src_text[end:]
        hints = re.findall(rf"\.method [^\n]*{re.escape(hint_name)}[^\n]*", src_text)
        raise RuntimeError(f"Could not locate {hint_name} containing {required_substr!r}. Found: {hints[:10]}")

    text = _patch_overload_with(
        text,
        r"\.method [^\n]*shouldFilterApplication\(Lcom/android/server/pm/pkg/PackageStateInternal;ILandroid/content/ComponentName;IIZ*\)Z",
        "isCallerSameApp",
        hook_should_filter,
        "shouldFilterApplication",
    )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*checkUidPermission\(Ljava/lang/String;I\)I",
        hook_check_uid_perm,
        "checkUidPermission",
    )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*getPackagesHoldingPermissions\(\[Ljava/lang/String;JI\)Landroid/content/pm/ParceledListSlice;",
        hook_perms,
        "getPackagesHoldingPermissions",
    )
    text = _patch_overload_with(
        text,
        r"\.method [^\n]*getInstallSource\(Ljava/lang/String;I+\)Lcom/android/server/pm/InstallSource;",
        "->getInstallSource()Lcom/android/server/pm/InstallSource;",
        hook_install_source,
        "getInstallSource",
    )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*applyPostServiceResolutionFilter\(Ljava/util/List;Ljava/lang/String;II\)Ljava/util/List;",
        hook_service_filter,
        "applyPostServiceResolutionFilter",
    )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*applyPostResolutionFilter\(Ljava/util/List;Ljava/lang/String;ZIZILandroid/content/Intent;\)Ljava/util/List;",
        hook_activity_filter,
        "applyPostResolutionFilter",
    )

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_permission_manager_service_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->shouldHideUid" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def make_hook(uid_param):
        def hook(block):
            block = _bump_locals(block, 3)
            insert_pos = find_first_instruction_pos(block)
            inject = (
                "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
                "    move-result v1\n\n"
                "    const/4 v2, 0x0\n\n"
                f"    move/from16 v0, {uid_param}\n\n"
                "    invoke-static {v2, v1, v0}, Lcom/android/server/pif/HmaSystemService;->shouldHideUid"
                "(Ljava/lang/Object;II)Z\n\n"
                "    move-result v1\n\n"
                "    if-eqz v1, :cond_pif_pms_uid_ok\n\n"
                "    const/4 v0, -0x1\n\n"
                "    return v0\n\n"
                "    :cond_pif_pms_uid_ok\n"
            )
            return block[:insert_pos] + inject + block[insert_pos:]
        return hook

    pat_int_first = r"\.method [^\n]*checkUidPermission\(ILjava/lang/String;[^)]*\)I"
    pat_str_first = r"\.method [^\n]*checkUidPermission\(Ljava/lang/String;I\)I"
    if re.search(pat_int_first, text):
        text = _patch_method_regex(text, pat_int_first, make_hook("p1"), "checkUidPermission")
    else:
        text = _patch_method_regex(text, pat_str_first, make_hook("p2"), "checkUidPermission")
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_broadcast_helper_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->onPackageBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook(block):
        block = _bump_locals(block, 3)
        insert_pos = find_first_instruction_pos(block)
        inject = (
            "    move-object/from16 v0, p1\n\n"
            "    move-object/from16 v1, p2\n\n"
            "    move-object/from16 v2, p3\n\n"
            "    invoke-static {v0, v1, v2}, Lcom/android/server/pif/HmaSystemService;->onPackageBroadcast"
            "(Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)V\n\n"
        )
        return block[:insert_pos] + inject + block[insert_pos:]

    pat_a15 = r"\.method [^\n]*sendPackageBroadcastAndNotify\(Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;"
    pat_a14 = r"\.method [^\n]*sendPackageBroadcast\(Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;"
    if re.search(pat_a15, text):
        text = _patch_method_regex(text, pat_a15, hook, "sendPackageBroadcastAndNotify")
    else:
        text = _patch_method_regex(text, pat_a14, hook, "sendPackageBroadcast")
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_usage_stats_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->filterUsage" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def _hook_events_after_restore(block, pkg_param, name):
        block = _bump_locals(block, 3)
        pattern = re.compile(
            rf"(invoke-static(?:/range)? \{{[^}}]+\}}, Landroid/os/Binder;->restoreCallingIdentity\(J\)V\s+{DIR_SEP})"
            rf"(return-object (v\d+))"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError(f"Could not locate BinderService.{name} return anchor:\n{block}")
        ev_reg = m.group(3)
        inject = (
            f"move-object/16 v2, {ev_reg}\n\n"
            f"    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
            f"    move-result v0\n\n"
            f"    move-object/16 v1, {pkg_param}\n\n"
            f"    invoke-static/range {{v0 .. v2}}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            f"(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            f"    move-result-object v0\n\n"
            f"    return-object v0"
        )
        return block[:m.start(2)] + inject + block[m.end(2):]

    def hook_query_usage_stats(block):
        pattern = re.compile(
            rf"(invoke-virtual/range \{{v(\d+) \.\. v(\d+)\}}, Lcom/android/server/usage/UsageStatsService;->queryUsageStats"
            rf"\(IIJJZ?\)Ljava/util/List;\s+{DIR_SEP}move-result-object (v\d+)\s+{DIR_SEP}"
            rf"if-eqz \4, :cond_[A-Za-z0-9_]+\s+{DIR_SEP})"
            rf"(new-instance (v\d+), Landroid/content/pm/ParceledListSlice;)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError(f"Could not locate BinderService.queryUsageStats slice anchor:\n{block}")
        base = int(m.group(2))
        r0, r1, r2 = f"v{base + 3}", f"v{base + 4}", f"v{base + 5}"
        list_reg = m.group(4)
        inject = (
            f"move-object/16 {r2}, {list_reg}\n\n"
            f"    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
            f"    move-result {r0}\n\n"
            f"    move-object/16 {r1}, p6\n\n"
            f"    invoke-static/range {{{r0} .. {r2}}}, Lcom/android/server/pif/HmaSystemService;->filterUsageStats"
            f"(ILjava/lang/String;Ljava/util/List;)Ljava/util/List;\n\n"
            f"    move-result-object {list_reg}\n\n    "
        )
        return block[:m.start(5)] + inject + block[m.start(5):]

    def hook_query_events_helper(block):
        pattern = re.compile(
            rf"(invoke-virtual/range \{{v(\d+) \.\. v(\d+)\}}, Lcom/android/server/usage/UsageStatsService;->queryEventsWithQueryFilters"
            rf"\(IJJI\[ILandroid/util/ArraySet;\)Landroid/app/usage/UsageEvents;\s+{DIR_SEP}move-result-object (v\d+))"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError(f"Could not locate BinderService.queryEventsHelper anchor:\n{block}")
        base = int(m.group(2))
        r0, r1, r2 = f"v{base + 2}", f"v{base + 3}", f"v{base + 4}"
        ev_reg = m.group(4)
        inject = (
            f"\n\n    move-object/16 {r2}, {ev_reg}\n\n"
            f"    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
            f"    move-result {r0}\n\n"
            f"    move-object/16 {r1}, p6\n\n"
            f"    invoke-static/range {{{r0} .. {r2}}}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            f"(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            f"    move-result-object {ev_reg}"
        )
        return block[:m.end()] + inject + block[m.end():]

    def hook_query_events_pkg(block):
        pattern = re.compile(
            rf"(invoke-virtual/range \{{v(\d+) \.\. v(\d+)\}}, Lcom/android/server/usage/UsageStatsService;->queryEventsForPackage"
            rf"\(IJJLjava/lang/String;Z?\)Landroid/app/usage/UsageEvents;\s+{DIR_SEP}move-result-object (v\d+))"
        )
        m = pattern.search(block)
        if not m:
            return _hook_events_after_restore(block, "p5", "queryEventsForPackage")
        base = int(m.group(2))
        r0, r1, r2 = f"v{base + 2}", f"v{base + 3}", f"v{base + 4}"
        ev_reg = m.group(4)
        inject = (
            f"\n\n    move-object/16 {r2}, {ev_reg}\n\n"
            f"    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
            f"    move-result {r0}\n\n"
            f"    move-object/16 {r1}, p5\n\n"
            f"    invoke-static/range {{{r0} .. {r2}}}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            f"(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            f"    move-result-object {ev_reg}"
        )
        return block[:m.end()] + inject + block[m.end():]

    text = _patch_method_regex(
        text,
        r"\.method [^\n]*queryUsageStats\(IJJLjava/lang/String;I?\)Landroid/content/pm/ParceledListSlice;",
        hook_query_usage_stats,
        "queryUsageStats",
    )
    if re.search(r"\.method [^\n]*queryEventsHelper\(", text):
        text = _patch_method_regex(
            text,
            r"\.method [^\n]*queryEventsHelper\(IJJLjava/lang/String;\[ILandroid/util/ArraySet;\)Landroid/app/usage/UsageEvents;",
            hook_query_events_helper,
            "queryEventsHelper",
        )
    else:
        text = _patch_method_regex(
            text,
            r"\.method [^\n]*queryEvents\(JJLjava/lang/String;\)Landroid/app/usage/UsageEvents;",
            lambda b: _hook_events_after_restore(b, "p5", "queryEvents"),
            "queryEvents",
        )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*queryEventsForPackage\(JJLjava/lang/String;\)Landroid/app/usage/UsageEvents;",
        hook_query_events_pkg,
        "queryEventsForPackage",
    )
    text = _patch_method_regex(
        text,
        r"\.method [^\n]*queryEventsForPackageForUser\(JJILjava/lang/String;Ljava/lang/String;\)Landroid/app/usage/UsageEvents;",
        lambda b: _hook_events_after_restore(b, "p7", "queryEventsForPackageForUser"),
        "queryEventsForPackageForUser",
    )
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_broadcast_process_queue_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook(block):
        insert_pos = find_first_instruction_pos(block)
        inject = "    invoke-static/range {p1 .. p1}, Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
        return block[:insert_pos] + inject + block[insert_pos:]

    text = _patch_method_regex(
        text,
        r"\.method [^\n]*enqueueOrReplaceBroadcast\(Lcom/android/server/am/BroadcastRecord;",
        hook,
        "enqueueOrReplaceBroadcast",
    )
    out_pat = r"\.method [^\n]*enqueueOutgoingBroadcast\(Lcom/android/server/am/BroadcastRecord;"
    if re.search(out_pat, text):
        text = _patch_method_regex(text, out_pat, hook, "enqueueOutgoingBroadcast")
    else:
        print("  [info] enqueueOutgoingBroadcast not present (API <= 34), skipped")

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_broadcast_queue_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook(block):
        insert_pos = find_first_instruction_pos(block)
        inject = "    invoke-static/range {p1 .. p1}, Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
        return block[:insert_pos] + inject + block[insert_pos:]

    patched = 0
    for meth in ("enqueueParallelBroadcastLocked", "enqueueOrderedBroadcastLocked"):
        pat = rf"\.method [^\n]*{meth}\(Lcom/android/server/am/BroadcastRecord;\)V"
        if re.search(pat, text):
            text = _patch_method_regex(text, pat, hook, meth)
            patched += 1

    if patched:
        with open(smali_path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"  [patched] {smali_path} ({patched} A13 hook(s))")
    else:
        print(f"  [info] legacy BroadcastQueue methods not present (API >= 34), skipped")


def patch_broadcast_controller_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    pattern = re.compile(
        r"([ \t]*)(invoke-(?:virtual|direct|interface)(/range)? \{([^}]+)\}, "
        r"Lcom/android/server/am/BroadcastQueue[^;]*;->enqueueBroadcastLocked\(([^)]*)\)V)"
    )

    def _extract_record_reg(is_range, regs_str, params_str):
        arg_idx = 0
        pos = 0
        idx = 0
        while pos < len(params_str):
            if params_str.startswith("Lcom/android/server/am/BroadcastRecord;", pos):
                arg_idx = idx
                break
            is_arr = False
            while pos < len(params_str) and params_str[pos] == "[":
                is_arr = True
                pos += 1
            c = params_str[pos]
            if c == "L":
                pos = params_str.index(";", pos) + 1
                idx += 1
            elif c in ("J", "D") and not is_arr:
                pos += 1
                idx += 2
            else:
                pos += 1
                idx += 1
        slot = 1 + arg_idx
        if is_range:
            m_r = re.match(r"([vp])(\d+)\s*\.\.\s*([vp])(\d+)", regs_str.strip())
            if not m_r:
                raise RuntimeError(f"Cannot parse range registers: {regs_str}")
            return f"{m_r.group(1)}{int(m_r.group(2)) + slot}"
        regs = [r.strip() for r in regs_str.split(",") if r.strip()]
        return regs[slot]

    count = 0

    def _repl(m):
        nonlocal count
        indent, full_call, is_range, regs_str, params_str = (
            m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        )
        if "Lcom/android/server/am/BroadcastRecord;" not in params_str:
            return m.group(0)
        rec_reg = _extract_record_reg(bool(is_range), regs_str, params_str)
        count += 1
        return (
            f"{indent}invoke-static/range {{{rec_reg} .. {rec_reg}}}, "
            f"Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
            f"{indent}{full_call}"
        )

    new_text = pattern.sub(_repl, text)
    if count == 0:
        hints = [
            line.strip()
            for line in text.splitlines()
            if "enqueueBroadcast" in line or "BroadcastQueue" in line
        ][:20]
        raise RuntimeError(
            "Could not locate enqueueBroadcastLocked anchor in BroadcastController. Hints:\n"
            + "\n".join(hints)
        )

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(new_text)
    print(f"  [patched] {smali_path} ({count} hook(s))")


def patch_accessibility_manager_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->filterAccessibility" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_enabled(block):
        block = _bump_locals(block, 2)
        pattern = re.compile(
            rf"(monitor-exit v\d+\s+{DIR_SEP})(return-object (v\d+)\b)"
        )
        matches = list(pattern.finditer(block))
        if not matches:
            raise RuntimeError(f"Could not locate getEnabledAccessibilityServiceList return anchors:\n{block}")
        tail_regs = []
        for m in reversed(matches):
            reg = m.group(3)
            if reg not in tail_regs:
                tail_regs.append(reg)
            block = block[:m.start(2)] + f"goto/16 :cond_pif_a11y_{reg}" + block[m.end(2):]
        tail = ["\n"]
        for idx, reg in enumerate(tail_regs):
            tail.append(f"    :cond_pif_a11y_{reg}\n")
            tail.append(f"    move-object/from16 v0, {reg}\n\n")
            if idx < len(tail_regs) - 1:
                tail.append("    goto :cond_pif_a11y_filter\n\n")
        tail.extend([
            "    :cond_pif_a11y_filter\n",
            "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n",
            "    move-result v1\n\n",
            "    invoke-static {v1, v0}, Lcom/android/server/pif/HmaSystemService;->filterAccessibilityServices"
            "(ILjava/util/List;)Ljava/util/List;\n\n",
            "    move-result-object v0\n\n",
            "    return-object v0\n",
        ])
        if not block.endswith("\n"):
            block += "\n"
        return block + "".join(tail)

    def hook_installed_slice(block):
        block = _bump_locals(block, 2)
        m_ret = re.search(
            rf"(invoke-direct(?:/range)? \{{([^}}]+)\}}, Landroid/content/pm/ParceledListSlice;-><init>\(Ljava/util/List;\)V\s+{DIR_SEP})"
            rf"(return-object (v\d+))",
            block,
        )
        if m_ret:
            slice_reg = m_ret.group(4)
            inject = (
                f"move-object/from16 v1, {slice_reg}\n\n"
                f"    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
                f"    move-result v0\n\n"
                f"    invoke-static {{v0, v1}}, Lcom/android/server/pif/HmaSystemService;->filterAccessibilitySlice"
                f"(ILandroid/content/pm/ParceledListSlice;)Landroid/content/pm/ParceledListSlice;\n\n"
                f"    move-result-object v0\n\n"
                f"    return-object v0"
            )
            return block[:m_ret.start(3)] + inject + block[m_ret.end(3):]

        block, uid_reg = _alloc_scratch_reg(block, "v1")
        m = re.search(
            r"(invoke-direct \{(v\d+), (v\d+)\}, Landroid/content/pm/ParceledListSlice;-><init>\(Ljava/util/List;\)V)",
            block,
        )
        if not m:
            raise RuntimeError(f"Could not locate getInstalledAccessibilityServiceList anchor:\n{block}")
        slice_reg = m.group(2)
        if uid_reg == slice_reg:
            uid_reg = "v2" if slice_reg == "v1" else "v1"
        inject = (
            f"\n\n    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I\n\n"
            f"    move-result {uid_reg}\n\n"
            f"    invoke-static {{{uid_reg}, {slice_reg}}}, Lcom/android/server/pif/HmaSystemService;->filterAccessibilitySlice"
            f"(ILandroid/content/pm/ParceledListSlice;)Landroid/content/pm/ParceledListSlice;\n\n"
            f"    move-result-object {slice_reg}"
        )
        return block[:m.end()] + inject + block[m.end():]

    def hook_installed_list(block):
        block = _bump_locals(block, 2)
        matches = list(re.finditer(r"\breturn-object (v\d+|p\d+)\b", block))
        if not matches:
            raise RuntimeError(f"Could not locate getInstalledAccessibilityServiceList(I)List return:\n{block}")
        tail_regs = []
        for m in reversed(matches):
            reg = m.group(1)
            if reg not in tail_regs:
                tail_regs.append(reg)
            block = block[:m.start()] + f"goto/16 :cond_pif_a11y_inst_{reg}" + block[m.end():]
        tail = ["\n"]
        for idx, reg in enumerate(tail_regs):
            tail.append(f"    :cond_pif_a11y_inst_{reg}\n")
            if reg != "v0":
                tail.append(f"    move-object/from16 v0, {reg}\n\n")
            if idx < len(tail_regs) - 1:
                tail.append("    goto :cond_pif_a11y_inst_filter\n\n")
        tail.extend([
            "    :cond_pif_a11y_inst_filter\n",
            "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n",
            "    move-result v1\n\n",
            "    invoke-static {v1, v0}, Lcom/android/server/pif/HmaSystemService;->filterAccessibilityServices"
            "(ILjava/util/List;)Ljava/util/List;\n\n",
            "    move-result-object v0\n\n",
            "    return-object v0\n",
        ])
        if not block.endswith("\n"):
            block += "\n"
        return block + "".join(tail)

    text = _patch_method_regex(
        text,
        r"\.method [^\n]*getEnabledAccessibilityServiceList\(II\)Ljava/util/List;",
        hook_enabled,
        "getEnabledAccessibilityServiceList",
    )
    pat_slice = r"\.method [^\n]*getInstalledAccessibilityServiceList\(I\)Landroid/content/pm/ParceledListSlice;"
    pat_list = r"\.method [^\n]*getInstalledAccessibilityServiceList\(I\)Ljava/util/List;"
    if re.search(pat_slice, text):
        text = _patch_method_regex(text, pat_slice, hook_installed_slice, "getInstalledAccessibilityServiceList")
    else:
        text = _patch_method_regex(text, pat_list, hook_installed_list, "getInstalledAccessibilityServiceList")
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_activity_starter_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->shouldHideActivityLaunch" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook(block):
        block = _bump_locals(block, 5)
        insert_pos = find_first_instruction_pos(block)
        inject = (
            "    move-object/from16 v1, p1\n\n"
            "    iget v0, v1, Lcom/android/server/wm/ActivityStarter$Request;->callingUid:I\n\n"
            "    iget-object v2, v1, Lcom/android/server/wm/ActivityStarter$Request;->callingPackage:Ljava/lang/String;\n\n"
            "    iget-object v3, v1, Lcom/android/server/wm/ActivityStarter$Request;->intent:Landroid/content/Intent;\n\n"
            "    const/4 v4, 0x0\n\n"
            "    invoke-static {v0, v2, v4, v3}, Lcom/android/server/pif/HmaSystemService;->shouldHideActivityLaunch"
            "(ILjava/lang/String;Landroid/content/ComponentName;Landroid/content/Intent;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_launch_ok\n\n"
            "    const/16 v0, -0x5b\n\n"
            "    return v0\n\n"
            "    :cond_pif_launch_ok\n"
        )
        return block[:insert_pos] + inject + block[insert_pos:]

    text = _patch_method_regex(
        text,
        r"\.method (?:(?:public|private|protected|final|synchronized|blacklist|greylist) )*executeRequest\(Lcom/android/server/wm/ActivityStarter\$Request;\)I",
        hook,
        "executeRequest",
    )
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def rebuild_jar(input_jar, output_jar, replaced_dex_map, added_dex_map):
    os.makedirs(os.path.dirname(os.path.abspath(output_jar)), exist_ok=True)
    tmp_out = output_jar + ".tmp"
    with zipfile.ZipFile(input_jar, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
        for info in zin.infolist():
            if info.filename in replaced_dex_map:
                data_path = replaced_dex_map[info.filename]
                with open(data_path, "rb") as f:
                    data = f.read()
                new_info = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
                new_info.compress_type = zipfile.ZIP_STORED
                zout.writestr(new_info, data)
            elif info.filename in added_dex_map:
                continue
            else:
                data = zin.read(info.filename)
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                zout.writestr(new_info, data)

        for name, path in added_dex_map.items():
            with open(path, "rb") as f:
                data = f.read()
            new_info = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
            new_info.compress_type = zipfile.ZIP_STORED
            zout.writestr(new_info, data)

    shutil.move(tmp_out, output_jar)
    print(f"[ok] wrote {output_jar} ({os.path.getsize(output_jar)} bytes)")


def patch_jar_set(smali_cp, api, jar_in, class_patchers, extra_dex, jar_out, optional_classes=None):
    baksmali_cls = "com.android.tools.smali.baksmali.Main"
    smali_cls = "com.android.tools.smali.smali.Main"

    cls_to_dex, next_dex = find_dex_map(jar_in, list(class_patchers.keys()), optional_classes)
    dex_to_targets = {}
    for cls, dex_name in cls_to_dex.items():
        dex_to_targets.setdefault(dex_name, []).append((cls, class_patchers[cls]))
    print(f"[scan] {os.path.basename(jar_in)} class mapping: {cls_to_dex} (extra -> {next_dex})")

    with tempfile.TemporaryDirectory(prefix="pif_patch_", ignore_cleanup_errors=True) as work:
        replaced_map = {}
        with zipfile.ZipFile(jar_in, "r") as z:
            for dex_name in dex_to_targets:
                z.extract(dex_name, work)

        for dex_name, items in dex_to_targets.items():
            smali_dir = os.path.join(work, dex_name.replace(".", "_"))
            run_tool(smali_cp, baksmali_cls, ["d", "-l", "-a", api, "-o", smali_dir, os.path.join(work, dex_name)])
            for cls_desc, patch_fn in items:
                rel_smali = cls_desc[1:-1].replace("/", os.sep) + ".smali"
                patch_fn(os.path.join(smali_dir, rel_smali))
            out_dex = os.path.join(work, "patched_" + dex_name)
            run_tool(smali_cp, smali_cls, ["a", "-a", api, "-o", out_dex, smali_dir])
            replaced_map[dex_name] = out_dex

        rebuild_jar(jar_in, jar_out, replaced_map, {next_dex: extra_dex})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smali-cp", required=True)
    parser.add_argument("--framework-in", required=True)
    parser.add_argument("--services-in", required=True)
    parser.add_argument("--framework-extra-dex", required=True)
    parser.add_argument("--services-extra-dex", required=True)
    parser.add_argument("--framework-out", required=True)
    parser.add_argument("--services-out", required=True)
    parser.add_argument("--api", default="36")
    args = parser.parse_args()

    print("[1/2] Patching framework.jar...")
    patch_jar_set(
        args.smali_cp,
        args.api,
        args.framework_in,
        {
            "Landroid/app/Instrumentation;": patch_instrumentation,
            "Landroid/app/ApplicationPackageManager;": patch_application_package_manager,
            "Landroid/security/KeyStore2;": patch_keystore2,
            "Landroid/security/KeyStoreSecurityLevel;": patch_keystore_security_level,
            "Landroid/security/keystore2/AndroidKeyStoreSpi;": patch_android_keystore_spi,
        },
        args.framework_extra_dex,
        args.framework_out,
    )

    print("[2/2] Patching services.jar...")
    patch_jar_set(
        args.smali_cp,
        args.api,
        args.services_in,
        {
            "Lcom/android/server/am/ActivityManagerService;": patch_activity_manager_service,
            "Lcom/android/server/am/BroadcastProcessQueue;": patch_broadcast_process_queue_hma,
            "Lcom/android/server/am/BroadcastQueue;": patch_broadcast_queue_hma,
            "Lcom/android/server/am/BroadcastController;": patch_broadcast_controller_hma,
            "Lcom/android/server/accessibility/AccessibilityManagerService;": patch_accessibility_manager_hma,
            "Lcom/android/server/pm/ComputerEngine;": patch_computer_engine_hma,
            "Lcom/android/server/pm/permission/PermissionManagerService;": patch_permission_manager_service_hma,
            "Lcom/android/server/pm/BroadcastHelper;": patch_broadcast_helper_hma,
            "Lcom/android/server/usage/UsageStatsService$BinderService;": patch_usage_stats_hma,
            "Lcom/android/server/wm/ActivityStarter;": patch_activity_starter_hma,
        },
        args.services_extra_dex,
        args.services_out,
        optional_classes={
            "Lcom/android/server/am/BroadcastController;",
            "Lcom/android/server/am/BroadcastProcessQueue;",
            "Lcom/android/server/am/BroadcastQueue;",
        },
    )


if __name__ == "__main__":
    main()
