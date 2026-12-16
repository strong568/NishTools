#!/usr/bin/env python3
"""
Surgically patches Android (SDK 33-37) framework.jar and services.jar with:
  1. Instrumentation.newApplication -> PropImitationHooks.setProps(Context)
  2. ApplicationPackageManager.hasSystemFeature -> PropImitationHooks.overrideSystemFeature(name)
  3. KeyStore2 / KeyStoreSecurityLevel / AndroidKeyStoreSpi -> KeyboxImitationHooks
  4. ActivityManagerService.onTransact -> PifSystemService.handleTransact
  5. ComputerEngine, PermissionManagerService, BroadcastHelper, BroadcastProcessQueue,
     BroadcastController, UsageStatsService$BinderService, AccessibilityManagerService,
     ActivityStarter -> HmaSystemService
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


def find_dex_map(jar_path, required_classes):
    """Locate which classesN.dex inside a JAR defines each required DEX descriptor."""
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
    missing = [c for c in required_classes if c not in mapping]
    if missing:
        raise RuntimeError(f"Could not locate classes in {jar_path}: {missing}")
    return mapping, next_dex


def patch_instrumentation(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->setProps" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. static newApplication(Class, Context)
    pat1 = re.compile(
        r"(\.method public static (?:whitelist )?newApplication\(Ljava/lang/Class;Landroid/content/Context;\)Landroid/app/Application;.*?\.locals \d+[^\n]*\n(?:[ \t]*\.(?:param|annotation|end annotation|line|local|prologue)[^\n]*\n)*)",
        re.DOTALL,
    )
    m1 = pat1.search(text)
    if not m1:
        raise RuntimeError("Could not locate static Instrumentation.newApplication(Class, Context)")
    # Find the exact insert point right before "invoke-virtual {p0}, Ljava/lang/Class;->newInstance()"
    method1_start = m1.start()
    method1_end = text.find(".end method", method1_start)
    block1 = text[method1_start:method1_end]
    target1 = "    invoke-virtual {p0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;"
    if target1 not in block1:
        raise RuntimeError("Unexpected body in static Instrumentation.newApplication")
    hook1 = "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block1 = block1.replace(target1, hook1 + target1, 1)
    text = text[:method1_start] + block1 + text[method1_end:]

    # 2. virtual newApplication(ClassLoader, String, Context)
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
    hook2 = "    invoke-static {p3}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block2 = block2.replace(target2, hook2 + target2, 1)
    text = text[:idx2] + block2 + text[method2_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def _bump_locals(block, min_locals):
    m = re.search(r"(\.locals )(\d+)", block)
    if not m:
        raise RuntimeError("Could not find .locals directive in method block")
    cur = int(m.group(2))
    if cur >= min_locals:
        return block
    return block[:m.start(2)] + str(min_locals) + block[m.end(2):]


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
        r"    (invoke-(?:virtual|direct)) \{p0, (v\d+)\}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
        r"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
        r"move-result-object (v\d+)\s+"
        r"check-cast \3, Landroid/system/keystore2/KeyEntryResponse;\s+"
        r"(?:\.line \d+\s+)?"
        r"return-object \3",
        block,
    )
    if not call_m:
        raise RuntimeError("Unexpected body in KeyStore2.getKeyEntry")
    invoke_op, req_reg = call_m.group(1), call_m.group(2)
    replacement = (
        f"    :try_start_pif_get\n"
        f"    {invoke_op} {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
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
            r"    (invoke-(?:virtual|direct)) \{p0, (v\d+)\}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            r"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
            r"(?:\.line \d+\s+)?"
            r"return-void",
            d_block,
        )
        if not d_call:
            raise RuntimeError(f"Unexpected body in KeyStore2.{label_sfx}")
        invoke_op, req_reg = d_call.group(1), d_call.group(2)
        d_rep = (
            f"    invoke-static {{p1}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onDeleteKey"
            f"(Landroid/system/keystore2/KeyDescriptor;)Z\n\n"
            f"    move-result v1\n\n"
            f"    :try_start_pif_{label_sfx}\n"
            f"    {invoke_op} {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            f"(Landroid/security/KeyStore2$CheckedRemoteRequest;)Ljava/lang/Object;\n"
            f"    :try_end_pif_{label_sfx}\n"
            f"    .catch Landroid/security/KeyStoreException; {{:try_start_pif_{label_sfx} .. :try_end_pif_{label_sfx}}} :catch_pif_{label_sfx}\n\n"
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
            r"(invoke-interface \{p1, p0\}, Landroid/system/keystore2/IKeystoreService;->getSecurityLevel"
            r"\(I\)Landroid/system/keystore2/IKeystoreSecurityLevel;\s+move-result-object (v\d+))",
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

    # 1. generateKey: pre-check (challenge limit + optional forceSoftwareTee) + try/catch hardware + broken-TEE fallback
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
        r"    invoke-direct \{p0, (v\d+)\}, Landroid/security/KeyStoreSecurityLevel;->(retryBusyException|handleExceptions)"
        r"\(Landroid/security/CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
        r"move-result-object (v\d+|p\d+)\s+"
        r"check-cast \3, Landroid/system/keystore2/KeyMetadata;\s+"
        r"return-object \3",
        block,
    )
    if not m:
        raise RuntimeError("Unexpected body in KeyStoreSecurityLevel.generateKey")
    lambda_reg = m.group(1)
    helper_name = m.group(2)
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
        f"    invoke-direct {{p0, {lambda_reg}}}, Landroid/security/KeyStoreSecurityLevel;->{helper_name}"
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
    op_block = text[op_idx:op_end]
    op_anchor = "    invoke-static {}, Landroid/os/StrictMode;->noteDiskWrite()V"
    if op_anchor not in op_block:
        raise RuntimeError("Unexpected body in KeyStoreSecurityLevel.createOperation")
    op_hook = (
        op_anchor + "\n\n"
        "    invoke-static {p1, p2}, Lcom/android/internal/pif/KeyboxImitationHooks;->onCreateOperation"
        "(Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;)Landroid/security/KeyStoreOperation;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_hw_op\n\n"
        "    return-object v0\n\n"
        "    :cond_pif_hw_op"
    )
    op_block = op_block.replace(op_anchor, op_hook, 1)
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
    block = text[idx:end]
    locals_m = re.search(r"\.locals (\d+)", block)
    if not locals_m or int(locals_m.group(1)) < 2:
        raise RuntimeError("hasSystemFeature needs at least 2 locals for the PIF hook")
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature"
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
    block = text[idx:end]
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    const v0, 0x50494601\n\n"
        "    if-ne p1, v0, :cond_pif_skip\n\n"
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


def _patch_method(text, method_sig, patch_fn):
    idx = text.find(method_sig)
    if idx < 0:
        raise RuntimeError(f"Could not locate {method_sig}")
    end = text.find(".end method", idx)
    if end < 0:
        raise RuntimeError(f"Could not locate .end method for {method_sig}")
    patched_block = patch_fn(text[idx:end])
    return text[:idx] + patched_block + text[end:]


def patch_computer_engine_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_should_filter(block):
        pattern = re.compile(
            r"invoke-virtual \{p0, v4, v3\}, Lcom/android/server/pm/ComputerEngine;->isCallerSameApp\(Ljava/lang/String;I\)Z\s+"
            r"move-result v4\s+"
            r"if-eqz v4, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?return v2\s+(?:\.line \d+\s+)?\1\b"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate isCallerSameApp anchor in shouldFilterApplication")
        hook = (
            "\n\n    invoke-interface {p1}, Lcom/android/server/pm/pkg/PackageStateInternal;->getPackageName()Ljava/lang/String;\n\n"
            "    move-result-object v4\n\n"
            "    invoke-static {p0, v3, v4}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v4\n\n"
            "    if-eqz v4, :cond_pif_hma_allow\n\n"
            "    return v1\n\n"
            "    :cond_pif_hma_allow\n"
        )
        return block[:m.end()] + hook + block[m.end():]

    def hook_check_uid_perm(block):
        insert_pos = find_first_instruction_pos(block)
        hook = (
            "    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v0\n\n"
            "    invoke-static {p0, v0, p2}, Lcom/android/server/pif/HmaSystemService;->shouldHideUid"
            "(Ljava/lang/Object;II)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_uid_perm_ok\n\n"
            "    const/4 v0, -0x1\n\n"
            "    return v0\n\n"
            "    :cond_pif_uid_perm_ok\n"
        )
        return block[:insert_pos] + hook + block[insert_pos:]

    def hook_perms(block):
        pattern = re.compile(
            r"invoke-interface \{v0, v1, p1\}, Lcom/android/server/pm/IPackageManagerServiceExt;->shouldFilterPackageHoldingPermissions"
            r"\(Ljava/lang/String;\[Ljava/lang/String;\)Z\s+"
            r"move-result v0\s+"
            r"if-eqz v0, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?(goto(?:/16|/32)? :[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?\1\b"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate shouldFilterPackageHoldingPermissions anchor in getPackagesHoldingPermissions")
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
        pattern = re.compile(
            r"(invoke-interface \{v0\}, Lcom/android/server/pm/pkg/PackageStateInternal;->getInstallSource\(\)"
            r"Lcom/android/server/pm/InstallSource;\s+move-result-object v1\s+(?:\.line \d+\s+)?)"
            r"(return-object v1)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate getInstallSource return anchor")
        hook = (
            "if-eqz v1, :cond_pif_keep_src\n\n"
            "    invoke-static {p0, p2, p1, v1}, Lcom/android/server/pif/HmaSystemService;->spoofInstallSource"
            "(Ljava/lang/Object;ILjava/lang/String;Lcom/android/server/pm/InstallSource;)Lcom/android/server/pm/InstallSource;\n\n"
            "    move-result-object v1\n\n"
            "    :cond_pif_keep_src\n    "
        )
        return block[:m.start(2)] + hook + block[m.start(2):]

    def hook_service_filter(block):
        pattern = re.compile(
            r"(invoke-interface/range \{v0 \.\. v5\}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            r"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+"
            r"move-result v0\s+"
            r"if-nez v0, :cond_[A-Za-z0-9_]+\s+(?:\.line \d+\s+)?)"
            r"(goto(?:/16|/32)? :[A-Za-z0-9_]+)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate applyPostServiceResolutionFilter anchor")
        hook = (
            "iget-object v0, v9, Landroid/content/pm/ResolveInfo;->serviceInfo:Landroid/content/pm/ServiceInfo;\n\n"
            "    iget-object v0, v0, Landroid/content/pm/ServiceInfo;->packageName:Ljava/lang/String;\n\n"
            "    invoke-static {v1, v2, v0}, Lcom/android/server/pif/HmaSystemService;->shouldHidePackage"
            "(Ljava/lang/Object;ILjava/lang/String;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_srv_keep\n\n"
            "    invoke-interface {v6, v8}, Ljava/util/List;->remove(I)Ljava/lang/Object;\n\n"
            "    :cond_pif_srv_keep\n    "
        )
        return block[:m.start(2)] + hook + block[m.start(2):]

    def hook_activity_filter(block):
        pattern = re.compile(
            r"(invoke-virtual \{v1, v2, v9\}, Lcom/android/server/pm/ComputerEngine;->getPackageStateInternal"
            r"\(Ljava/lang/String;I\)Lcom/android/server/pm/pkg/PackageStateInternal;\s+"
            r"move-result-object v4\s+"
            r"(?:\.(?:line|local)[^\n]*\n\s+)*)"
            r"(if-nez p5, (:cond_[A-Za-z0-9_]+).*?"
            r"invoke-interface/range \{v0 \.\. v5\}, Lcom/android/server/pm/AppsFilterSnapshot;->shouldFilterApplication"
            r"\(Lcom/android/server/pm/snapshot/PackageDataSnapshot;ILjava/lang/Object;Lcom/android/server/pm/pkg/PackageStateInternal;I\)Z\s+"
            r"move-result v0\s+"
            r"if-nez v0, (:cond_[A-Za-z0-9_]+))",
            re.DOTALL,
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate applyPostResolutionFilter anchor")
        remove_lbl = m.group(4)
        hook = (
            "move/from16 v9, p5\n\n"
            "    invoke-static {v1, v3, v2, v9}, Lcom/android/server/pif/HmaSystemService;->shouldHideResolution"
            "(Ljava/lang/Object;ILjava/lang/String;Z)Z\n\n"
            "    move-result v9\n\n"
            "    if-eqz v9, :cond_pif_act_keep\n\n"
            f"    goto {remove_lbl}\n\n"
            "    :cond_pif_act_keep\n    "
        )
        return block[:m.start(2)] + hook + block[m.start(2):]

    text = _patch_method(
        text,
        ".method public final shouldFilterApplication(Lcom/android/server/pm/pkg/PackageStateInternal;ILandroid/content/ComponentName;IIZZ)Z",
        hook_should_filter,
    )
    text = _patch_method(
        text,
        ".method public final checkUidPermission(Ljava/lang/String;I)I",
        hook_check_uid_perm,
    )
    text = _patch_method(
        text,
        ".method public getPackagesHoldingPermissions([Ljava/lang/String;JI)Landroid/content/pm/ParceledListSlice;",
        hook_perms,
    )
    text = _patch_method(
        text,
        ".method private getInstallSource(Ljava/lang/String;II)Lcom/android/server/pm/InstallSource;",
        hook_install_source,
    )
    text = _patch_method(
        text,
        ".method private applyPostServiceResolutionFilter(Ljava/util/List;Ljava/lang/String;II)Ljava/util/List;",
        hook_service_filter,
    )
    text = _patch_method(
        text,
        ".method public final applyPostResolutionFilter(Ljava/util/List;Ljava/lang/String;ZIZILandroid/content/Intent;)Ljava/util/List;",
        hook_activity_filter,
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

    def hook(block):
        pattern = re.compile(
            r"(const/4 v0, -0x1\s+if-nez p2, (:cond_[A-Za-z0-9_]+)\s+(?:\.line \d+\s+)?return v0\s+(?:\.line \d+\s+)?\2\b)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate checkUidPermission null check anchor")
        inject = (
            "\n\n    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v1\n\n"
            "    const/4 v2, 0x0\n\n"
            "    invoke-static {v2, v1, p1}, Lcom/android/server/pif/HmaSystemService;->shouldHideUid"
            "(Ljava/lang/Object;II)Z\n\n"
            "    move-result v1\n\n"
            "    if-eqz v1, :cond_pif_pms_uid_ok\n\n"
            "    return v0\n\n"
            "    :cond_pif_pms_uid_ok\n"
        )
        return block[:m.end()] + inject + block[m.end():]

    text = _patch_method(text, ".method public checkUidPermission(ILjava/lang/String;I)I", hook)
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
        insert_pos = find_first_instruction_pos(block)
        inject = (
            "    move-object/from16 v0, p1\n\n"
            "    move-object/from16 v1, p2\n\n"
            "    move-object/from16 v2, p3\n\n"
            "    invoke-static {v0, v1, v2}, Lcom/android/server/pif/HmaSystemService;->onPackageBroadcast"
            "(Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)V\n\n"
        )
        return block[:insert_pos] + inject + block[insert_pos:]

    sig = (
        ".method private sendPackageBroadcastAndNotify("
        "Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;ILjava/lang/String;"
        "Landroid/content/IIntentReceiver;[I[ILandroid/util/SparseArray;Landroid/os/Bundle;)V"
    )
    text = _patch_method(text, sig, hook)
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_usage_stats_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->filterUsage" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_query_usage_stats(block):
        pattern = re.compile(
            r"(invoke-virtual/range \{v10 \.\. v17\}, Lcom/android/server/usage/UsageStatsService;->queryUsageStats"
            r"\(IIJJZ\)Ljava/util/List;\s+move-result-object v0\s+(?:\.line \d+\s+)?(?:\.local[^\n]*\n\s+)?"
            r"if-eqz v0, :cond_[A-Za-z0-9_]+\s+(?:\.line \d+\s+)?)"
            r"(new-instance v2, Landroid/content/pm/ParceledListSlice;)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate BinderService.queryUsageStats slice anchor")
        inject = (
            "invoke-static {v3, v8, v0}, Lcom/android/server/pif/HmaSystemService;->filterUsageStats"
            "(ILjava/lang/String;Ljava/util/List;)Ljava/util/List;\n\n"
            "    move-result-object v0\n\n    "
        )
        return block[:m.start(2)] + inject + block[m.start(2):]

    def hook_query_events_helper(block):
        pattern = re.compile(
            r"(invoke-virtual/range \{v7 \.\. v15\}, Lcom/android/server/usage/UsageStatsService;->queryEventsWithQueryFilters"
            r"\(IJJI\[ILandroid/util/ArraySet;\)Landroid/app/usage/UsageEvents;\s+move-result-object v7)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate BinderService.queryEventsHelper anchor")
        inject = (
            "\n\n    move-object/from16 v8, p6\n\n"
            "    invoke-static {v2, v8, v7}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            "(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            "    move-result-object v7"
        )
        return block[:m.end()] + inject + block[m.end():]

    def hook_query_events_pkg(block):
        pattern = re.compile(
            r"(invoke-virtual/range \{v0 \.\. v7\}, Lcom/android/server/usage/UsageStatsService;->queryEventsForPackage"
            r"\(IJJLjava/lang/String;Z\)Landroid/app/usage/UsageEvents;\s+move-result-object v0)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate BinderService.queryEventsForPackage anchor")
        inject = (
            "\n\n    invoke-static {v8, v6, v0}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            "(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            "    move-result-object v0"
        )
        return block[:m.end()] + inject + block[m.end():]

    def hook_query_events_pkg_user(block):
        pattern = re.compile(
            r"(invoke-static \{v10, v11\}, Landroid/os/Binder;->restoreCallingIdentity\(J\)V\s+(?:\.line \d+\s+)?)"
            r"(return-object v0)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate BinderService.queryEventsForPackageForUser return anchor")
        inject = (
            "invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n\n"
            "    move-result v2\n\n"
            "    invoke-static {v2, v1, v0}, Lcom/android/server/pif/HmaSystemService;->filterUsageEvents"
            "(ILjava/lang/String;Landroid/app/usage/UsageEvents;)Landroid/app/usage/UsageEvents;\n\n"
            "    move-result-object v0\n\n    "
        )
        return block[:m.start(2)] + inject + block[m.start(2):]

    text = _patch_method(text, ".method public queryUsageStats(IJJLjava/lang/String;I)Landroid/content/pm/ParceledListSlice;", hook_query_usage_stats)
    text = _patch_method(text, ".method private queryEventsHelper(IJJLjava/lang/String;[ILandroid/util/ArraySet;)Landroid/app/usage/UsageEvents;", hook_query_events_helper)
    text = _patch_method(text, ".method public queryEventsForPackage(JJLjava/lang/String;)Landroid/app/usage/UsageEvents;", hook_query_events_pkg)
    text = _patch_method(text, ".method public queryEventsForPackageForUser(JJILjava/lang/String;Ljava/lang/String;)Landroid/app/usage/UsageEvents;", hook_query_events_pkg_user)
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
        inject = "    invoke-static {p1}, Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
        return block[:insert_pos] + inject + block[insert_pos:]

    text = _patch_method(
        text,
        ".method public enqueueOrReplaceBroadcast(Lcom/android/server/am/BroadcastRecord;ILcom/android/server/am/BroadcastProcessQueue$BroadcastConsumer;)Lcom/android/server/am/BroadcastRecord;",
        hook,
    )
    text = _patch_method(
        text,
        ".method public enqueueOutgoingBroadcast(Lcom/android/server/am/BroadcastRecord;)V",
        hook,
    )
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_broadcast_controller_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    anchor = "    invoke-virtual {v3, v0}, Lcom/android/server/am/BroadcastQueue;->enqueueBroadcastLocked(Lcom/android/server/am/BroadcastRecord;)V"
    idx = text.find(anchor)
    if idx < 0:
        raise RuntimeError("Could not locate enqueueBroadcastLocked anchor in BroadcastController")
    inject = "    invoke-static {v0}, Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
    text = text[:idx] + inject + text[idx:]
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_accessibility_manager_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->filterAccessibility" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook_enabled(block):
        pattern = re.compile(
            r"(monitor-exit v0\s+(?:\.line \d+\s+)?)(return-object (v2|v6)\b)"
        )
        matches = list(pattern.finditer(block))
        if not matches:
            raise RuntimeError("Could not locate getEnabledAccessibilityServiceList return anchors")
        tail_regs = []
        for m in reversed(matches):
            reg = m.group(3)
            if reg not in tail_regs:
                tail_regs.append(reg)
            block = block[:m.start(2)] + f"goto/16 :cond_pif_a11y_{reg}" + block[m.end(2):]
        # Place the Binder + HMA call outside the synchronized try/catchall range so v0 (mLock) is never clobbered
        # or double-unlocked under :catchall_ec during ART verification.
        tail = ["\n"]
        for idx, reg in enumerate(tail_regs):
            tail.append(f"    :cond_pif_a11y_{reg}\n")
            tail.append(f"    move-object v0, {reg}\n\n")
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

    def hook_installed(block):
        pattern = re.compile(
            r"(invoke-direct \{v4, v3\}, Landroid/content/pm/ParceledListSlice;-><init>\(Ljava/util/List;\)V\s+(?:\.line \d+\s+)?)"
            r"(return-object v4)"
        )
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate getInstalledAccessibilityServiceList return anchor")
        inject = (
            "invoke-static {v1, v4}, Lcom/android/server/pif/HmaSystemService;->filterAccessibilitySlice"
            "(ILandroid/content/pm/ParceledListSlice;)Landroid/content/pm/ParceledListSlice;\n\n"
            "    move-result-object v4\n\n    "
        )
        return block[:m.start(2)] + inject + block[m.start(2):]

    text = _patch_method(text, ".method public getEnabledAccessibilityServiceList(II)Ljava/util/List;", hook_enabled)
    text = _patch_method(text, ".method public getInstalledAccessibilityServiceList(I)Landroid/content/pm/ParceledListSlice;", hook_installed)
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
        pattern = re.compile(r"(move-object/from16 v9, p1\s+)")
        m = pattern.search(block)
        if not m:
            raise RuntimeError("Could not locate request reg v9 in ActivityStarter.executeRequest")
        inject = (
            "\n    iget v0, v9, Lcom/android/server/wm/ActivityStarter$Request;->callingUid:I\n\n"
            "    iget-object v2, v9, Lcom/android/server/wm/ActivityStarter$Request;->callingPackage:Ljava/lang/String;\n\n"
            "    iget-object v3, v9, Lcom/android/server/wm/ActivityStarter$Request;->intent:Landroid/content/Intent;\n\n"
            "    const/4 v4, 0x0\n\n"
            "    invoke-static {v0, v2, v4, v3}, Lcom/android/server/pif/HmaSystemService;->shouldHideActivityLaunch"
            "(ILjava/lang/String;Landroid/content/ComponentName;Landroid/content/Intent;)Z\n\n"
            "    move-result v0\n\n"
            "    if-eqz v0, :cond_pif_launch_ok\n\n"
            "    const/16 v0, -0x5b\n\n"
            "    return v0\n\n"
            "    :cond_pif_launch_ok\n"
        )
        return block[:m.end()] + inject + block[m.end():]

    text = _patch_method(text, ".method private executeRequest(Lcom/android/server/wm/ActivityStarter$Request;)I", hook)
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


def patch_jar_set(smali_cp, api, jar_in, class_patchers, extra_dex, jar_out):
    baksmali_cls = "com.android.tools.smali.baksmali.Main"
    smali_cls = "com.android.tools.smali.smali.Main"

    cls_to_dex, next_dex = find_dex_map(jar_in, list(class_patchers.keys()))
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
    )


if __name__ == "__main__":
    main()
