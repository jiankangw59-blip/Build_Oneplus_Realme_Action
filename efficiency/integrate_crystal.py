"""Import only the pinned Crystal data plane, retaining the OEM kernel ABI."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent / "crystal"
DRIVER = "drivers/crystalfrostwork/crystal_hybridswap"
PIN = "13d291aef3d1d9607ad3fa5ff30dc23b2888a3da"
COMBINED_PROFILE = "crystal-lz4kds-le9uo"
IDLE_PROFILE = "crystal-lz4kds-le9uo-idle"
COMBINED_PROFILES = frozenset((COMBINED_PROFILE, IDLE_PROFILE))
CRYSTAL_PROFILES = {
    "crystal": {"sddc": False, "compressor": "lz4kd", "lock": True, "kunit": False},
    "crystal-lz4kds-test": {"sddc": True, "compressor": "lz4kd", "lock": False, "kunit": True},
    "crystal-lz4kds": {"sddc": True, "compressor": "lz4kds", "lock": True, "kunit": False},
    COMBINED_PROFILE: {"sddc": True, "compressor": "lz4kds", "lock": True, "kunit": False},
    IDLE_PROFILE: {"sddc": True, "compressor": "lz4kds", "lock": True, "kunit": False},
}
PROFILE_CHOICES = ("baseline", "kcompressd", "le9uo", *CRYSTAL_PROFILES)
SDDC_INTEGRITY = {
    "upstream_commit": PIN,
    "source_file": DRIVER + "/sddc/crystal_sddc.c",
    "source_sha256": "e975964d635d04139f86a5e58ff383090c9d825254372430078fc888ac8712c3",
    "patch_sha256": "dea7c0e140926560adbe5fa6a30942c0f3b919c14690de613b49fdaf704e2554",
    "patched_sha256": "2e7114d360c7e07c1194538b59e1620040b8ed22719fa69689473b3ea3a500e8",
    "new_state_cases": 2, "expected_state_cases": 26, "expected_codec_cases": 6,
    "wire_format_changed": False, "exported_kmi_changed": False, "sddc_zms_native_enabled": False,
}
SDDC_STATS = {
    "upstream_commit": PIN,
    "ordered_patches": ["sddc-integrity.patch", "sddc-integrity-stats.patch"],
    "integrity_patch_sha256": SDDC_INTEGRITY["patch_sha256"],
    "stats_patch_sha256": "6690acd331ca6906ab065a389f67bdbaf917de5076e6cf9c42ff8165cfd6aba0",
    "files": {
        DRIVER + "/sddc/crystal_sddc.h": {
            "original_sha256": "f22e978381f9aa0c391229dbfc52753b8dfffa94e71715229b6fa0776d32001e",
            "after_integrity_sha256": "f22e978381f9aa0c391229dbfc52753b8dfffa94e71715229b6fa0776d32001e",
            "after_stats_sha256": "c3565977600b99388a85a0b71cf5114657812d53c40fafa0bac8e143d275c4a5",
        },
        DRIVER + "/sddc/crystal_sddc.c": {
            "original_sha256": SDDC_INTEGRITY["source_sha256"],
            "after_integrity_sha256": SDDC_INTEGRITY["patched_sha256"],
            "after_stats_sha256": "d55c3114ec9520f12fb5e936c27fedfa356577c41570ca48987985fd20e3785a",
        },
        DRIVER + "/zram_drv.c": {
            "original_sha256": "80c70a4b3988b1dd19a0881cb9032559238dd6a7290f2ecbbe70cc4d4f4382e8",
            "after_integrity_sha256": "80c70a4b3988b1dd19a0881cb9032559238dd6a7290f2ecbbe70cc4d4f4382e8",
            "after_stats_sha256": "d7c02f9ec237bb18787ea2981baf0c5d55a2652799fdcf033836ae88d0d3e72d",
        },
    },
    "read_only_stats_export": True, "wire_format_changed": False, "global_kmi_changed": False,
}
STATS_PLATFORM_DRIVER_SHA256 = "ad14a6cefdde5d29233b16b663e9e65d6bf870f634e66bc4872e625815508c55"
SDDC_KUNIT_CONFIG = {
    "target": SDDC_INTEGRITY["source_file"],
    "base_after_integrity_sha256": SDDC_INTEGRITY["patched_sha256"],
    "patch_sha256": "aaaa94ccca0319ba219c144008ced46daed4c912e40e14484b0df1fc957cf5ef",
    "patched_sha256": "0cfe9b5e40637d7a95f6363d19bb10f1ef39115c56445b5df4c9d348d7a8a3a9",
    "changed_cases": ["crystal_sddc_wb_sparse_state_test", "crystal_sddc_sample_eligibility_test"],
    "production_code_changed": False, "state_cases": 26, "codec_cases": 6, "skipped_cases_added": 0,
}

ZMS_STATS = {
    "source_file": DRIVER + "/zms.c",
    "source_sha256": "e3a15a8a0dfc2aa630af97dd6bd861f64f451d0e844f97279dd1927aedf5d949",
    "patch_sha256": "7d781a401ff0878e95bf38e71f919541329b15705d621a90538507480fe52754",
    "patched_sha256": "7d17ff5045a3eda87af7d9f304ea7e173321ab41001b8bf3ba11f42b521be153",
    "patch_file": "zms-exact-stats.patch", "fuzz": 0,
    "counter_batch": 32, "external_snapshot_sums_per_cpu_deltas": True,
    "hot_path_watermarks_changed": False, "kmi_layout_changed": False,
}


ZMS_BIO_PATCH = "zms-flush-worker.patch"
ZMS_BIO_PATCH_SHA256 = "ccb442b3e3055022d6251f2268201db1755440023bf1547f88dd5c9ff08a2b16"
ZMS_BIO_SOURCES = {
    DRIVER + "/zms.c": (ZMS_STATS["patched_sha256"],
                        "3f4bade521aed274d8d514d58c1dcddec5bbbc265c5d33635558c7e2db2df08d"),
    DRIVER + "/zms.h": ("1f86113461f73d69444e0e60a77186e1cb97c7b6a606c09166536a53fcfd50f5",
                        "f847d0b69ffd15caf5b80ad6633c38fa3696313407286072c0432051ae3d0546"),
}
ZMS_BIO_BASE_DRIVER = ("8d4a8ab7030c8a13c512bc5ab502d1f135d4ebaf1c8834c62ab94c41d34ea410",
                       "62ebb4ead4a83a805056f7c2fff73d4016d05faaf135a5ea5ee8da33ab046b91")
ZMS_BIO_COMBINED_DRIVER = (STATS_PLATFORM_DRIVER_SHA256,
                           "2a8dfb3821174e1e7dcdf5f383867553d18e77b19d3a2f7ff1df14849f0d8079")

ZMS_OPT_PATCH = "zms-noio-gc-pack.patch"
ZMS_OPT_PATCH_SHA256 = "1ef53715751fa6c2698e338e2032f9868a0e1fb685def832aa67a8236e4b6fb8"
ZMS_OPT_SOURCES = {
    DRIVER + "/zram_drv.c": (ZMS_BIO_COMBINED_DRIVER[1],
                             "b106b809cdc3963616af75d461dceb03b688327bed936dad61f5083254ab2c7b"),
    DRIVER + "/zms.c": (ZMS_BIO_SOURCES[DRIVER + "/zms.c"][1],
                        "bf95c8296b7c63bfa2a2cd293c85d2546f2110f2851ab4db86a031c0d4bafe52"),
    DRIVER + "/sddc/crystal_sddc.c": (SDDC_STATS["files"][DRIVER + "/sddc/crystal_sddc.c"]["after_stats_sha256"],
                                      "5ce422a46936271819dfe169f9fdaae6e2cde5f63c8398512ad4310586ea3984"),
}

WAVE5_HOTPATH_PATCH = "crystal-wave5-hotpath.patch"
WAVE5_HOTPATH_PATCH_SHA256 = "78332c0d9dba16f39b8179ed56e35487be0fb0d6adc47b46840ca1afb6f6fec8"
WAVE5_HOTPATH_SOURCES = {
    DRIVER + "/sddc/crystal_sddc.c": (ZMS_OPT_SOURCES[DRIVER + "/sddc/crystal_sddc.c"][1],
                                      "32edecc024fe9da6460093fa24a47bec6e58be51f9760866f05875dc028f9bcf"),
    DRIVER + "/zram_drv.c": (ZMS_OPT_SOURCES[DRIVER + "/zram_drv.c"][1],
                             "30562d7dce38113a73522a2db07b4ed45d028488a4f61948ff9865f1feb51795"),
    DRIVER + "/zram_drv.h": ("917572158f712a1a7c09e756e086fd18137f273429c51f7296209e6d86f0e9db",
                             "3687f3d0b645a3156438b2a9ec84b51a746ae3c662b11df57774a247461cc64b"),
}


def wave5_hotpath_patch_policy():
    raw = (HERE / WAVE5_HOTPATH_PATCH).read_bytes()
    if hashlib.sha256(raw).hexdigest() != WAVE5_HOTPATH_PATCH_SHA256:
        raise RuntimeError("Crystal Wave 5 hotpath overlay patch digest differs")
    text = raw.decode("utf-8")
    old = re.findall(r"^--- a/(.+)$", text, re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", text, re.M)
    if old != list(WAVE5_HOTPATH_SOURCES) or new != old:
        raise RuntimeError("Crystal Wave 5 hotpath overlay patch destinations differ")
    return {"patch_file": WAVE5_HOTPATH_PATCH, "patch_sha256": WAVE5_HOTPATH_PATCH_SHA256, "fuzz": 0,
            "files": {name: {"before_sha256": before, "patched_sha256": after}
                      for name, (before, after) in WAVE5_HOTPATH_SOURCES.items()}}


def zms_opt_patch_policy():
    raw = (HERE / ZMS_OPT_PATCH).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ZMS_OPT_PATCH_SHA256:
        raise RuntimeError("ZMS optimization overlay patch digest differs")
    text = raw.decode("utf-8")
    old = re.findall(r"^--- a/(.+)$", text, re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", text, re.M)
    if old != list(ZMS_OPT_SOURCES) or new != old:
        raise RuntimeError("ZMS optimization overlay patch destinations differ")
    return {"patch_file": ZMS_OPT_PATCH, "patch_sha256": ZMS_OPT_PATCH_SHA256, "fuzz": 0,
            "files": {name: {"before_sha256": before, "patched_sha256": after}
                      for name, (before, after) in ZMS_OPT_SOURCES.items()}}


def zms_bio_patch_policy(profile):
    driver = ZMS_BIO_COMBINED_DRIVER if profile in COMBINED_PROFILES else ZMS_BIO_BASE_DRIVER
    sources = {DRIVER + "/zram_drv.c": driver, **ZMS_BIO_SOURCES}
    raw = (HERE / ZMS_BIO_PATCH).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ZMS_BIO_PATCH_SHA256:
        raise RuntimeError("ZMS backing BIO patch digest differs")
    text = raw.decode("utf-8")
    old = re.findall(r"^--- a/(.+)$", text, re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", text, re.M)
    if old != list(sources) or new != old:
        raise RuntimeError("ZMS backing BIO patch destinations differ")
    return {"patch_file": ZMS_BIO_PATCH, "patch_sha256": ZMS_BIO_PATCH_SHA256, "fuzz": 0,
            "files": {name: {"before_sha256": before, "patched_sha256": after}
                      for name, (before, after) in sources.items()}}


def integrity_patch_policy():
    """Check the reviewed overlay independently of the immutable upstream manifest."""
    review = json.loads((HERE / "review/sddc-integrity.json").read_text(encoding="utf-8"))
    if any(review.get(name) != value for name, value in SDDC_INTEGRITY.items()):
        raise RuntimeError("Unreviewed SDDC integrity policy")
    raw = (HERE / "sddc-integrity.patch").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SDDC_INTEGRITY["patch_sha256"]:
        raise RuntimeError("SDDC integrity patch digest differs")
    text = raw.decode("utf-8")
    old = re.findall(r"^--- a/(.+)$", text, re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", text, re.M)
    if old != [SDDC_INTEGRITY["source_file"]] or new != old:
        raise RuntimeError("SDDC integrity patch destinations differ")
    return {**SDDC_INTEGRITY, "patch_file": "sddc-integrity.patch", "fuzz": 0}


def stats_patch_policy():
    review = json.loads((HERE / "review/sddc-integrity-stats.json").read_text(encoding="utf-8"))
    if any(review.get(name) != value for name, value in SDDC_STATS.items()):
        raise RuntimeError("Unreviewed SDDC stats policy")
    raw = (HERE / "sddc-integrity-stats.patch").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SDDC_STATS["stats_patch_sha256"]:
        raise RuntimeError("SDDC stats patch digest differs")
    old = re.findall(r"^--- a/(.+)$", raw.decode("utf-8"), re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", raw.decode("utf-8"), re.M)
    if set(old) != set(SDDC_STATS["files"]) or len(old) != 3 or new != old:
        raise RuntimeError("SDDC stats patch destinations differ")
    return {**SDDC_STATS, "files": {name: dict(values) for name, values in SDDC_STATS["files"].items()},
            "ordered_patches": list(SDDC_STATS["ordered_patches"]),
            "patch_file": "sddc-integrity-stats.patch", "fuzz": 0,
            "platform_driver_sha256": STATS_PLATFORM_DRIVER_SHA256}


def kunit_config_patch_policy():
    """This test-only overlay is not part of any non-test source chain."""
    review = json.loads((HERE / "review/sddc-kunit-config.json").read_text(encoding="utf-8"))
    if any(review.get(name) != value for name, value in SDDC_KUNIT_CONFIG.items()):
        raise RuntimeError("Unreviewed SDDC KUnit configuration policy")
    raw = (HERE / "sddc-kunit-config.patch").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SDDC_KUNIT_CONFIG["patch_sha256"]:
        raise RuntimeError("SDDC KUnit configuration patch digest differs")
    old = re.findall(r"^--- a/(.+)$", raw.decode("utf-8"), re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", raw.decode("utf-8"), re.M)
    if old != [SDDC_KUNIT_CONFIG["target"]] or new != old:
        raise RuntimeError("SDDC KUnit configuration patch destinations differ")
    return {**SDDC_KUNIT_CONFIG, "patch_file": "sddc-kunit-config.patch", "fuzz": 0,
            "ordered_patches": ["sddc-integrity.patch", "sddc-kunit-config.patch"]}


def zms_stats_patch_policy():
    review = json.loads((HERE / "review/zms-exact-stats.json").read_text(encoding="utf-8"))
    if any(review.get(name) != value for name, value in ZMS_STATS.items()):
        raise RuntimeError("Unreviewed ZMS exact-stat snapshot policy")
    raw = (HERE / ZMS_STATS["patch_file"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != ZMS_STATS["patch_sha256"]:
        raise RuntimeError("ZMS exact-stat patch digest differs")
    text = raw.decode("utf-8")
    old = re.findall(r"^--- a/(.+)$", text, re.M)
    new = re.findall(r"^\+\+\+ b/(.+)$", text, re.M)
    if old != [ZMS_STATS["source_file"]] or new != old:
        raise RuntimeError("ZMS exact-stat patch destination differs")
    return {**ZMS_STATS}


def apply_reviewed_overlay(files, policy, scratch_parent):
    """Apply only the already hash-checked patch to a bounded scratch tree."""
    program = shutil.which("patch")
    if not program and os.name == "nt":
        candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/usr/bin/patch.exe"
        if candidate.is_file():
            program = str(candidate)
    if not program:
        raise RuntimeError("GNU patch is required for the reviewed SDDC overlay")
    scratch_parent = scratch_parent.resolve()
    with tempfile.TemporaryDirectory(prefix=".crystal-sddc-integrity-", dir=scratch_parent) as temporary:
        root = Path(temporary).resolve()
        if root.parent != scratch_parent or not root.name.startswith(".crystal-sddc-integrity-"):
            raise RuntimeError("Unexpected SDDC patch scratch directory")
        for name, raw in files.items():
            target = (root / name).resolve()
            if not target.is_relative_to(root):
                raise RuntimeError("SDDC overlay source escapes its scratch tree")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        command = [program, "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(HERE / policy["patch_file"])]
        for extra in [["--dry-run"], []]:
            process = subprocess.run([*command, *extra], cwd=root, capture_output=True)
            if process.returncode:
                raise RuntimeError("SDDC integrity patch failed: " +
                                   (process.stdout + process.stderr).decode("utf-8", "replace")[-4000:])
        patched = {name: (root / name).read_bytes() for name in files}
    return patched


def apply_integrity_patch(raw, scratch_parent):
    policy = integrity_patch_policy()
    if hashlib.sha256(raw).hexdigest() != policy["source_sha256"]:
        raise RuntimeError("SDDC integrity source differs from the reviewed pin")
    patched = apply_reviewed_overlay({policy["source_file"]: raw}, policy, scratch_parent)[policy["source_file"]]
    if hashlib.sha256(patched).hexdigest() != policy["patched_sha256"]:
        raise RuntimeError("Patched SDDC source differs from the reviewed result")
    text = patched.decode("utf-8")
    if len(re.findall(r"\bKUNIT_CASE\(", text)) != policy["expected_state_cases"]:
        raise RuntimeError("Unexpected SDDC state KUnit case count")
    for name in ["crystal_sddc_delta_proof_identity_test", "crystal_sddc_resident_hash_error_test"]:
        if text.count("KUNIT_CASE(" + name + ")") != 1:
            raise RuntimeError("Missing SDDC integrity KUnit declaration: " + name)
    return patched, policy


def apply_stats_patch(pending, scratch_parent):
    policy = stats_patch_policy()
    files = {name: pending[name] for name in policy["files"]}
    for name, raw in files.items():
        if hashlib.sha256(raw).hexdigest() != policy["files"][name]["after_integrity_sha256"]:
            raise RuntimeError("SDDC stats input is not the reviewed integrity stage: " + name)
    patched = apply_reviewed_overlay(files, policy, scratch_parent)
    for name, raw in patched.items():
        if hashlib.sha256(raw).hexdigest() != policy["files"][name]["after_stats_sha256"]:
            raise RuntimeError("SDDC stats result differs: " + name)
    pending.update(patched)
    return policy


def apply_kunit_config_patch(raw, scratch_parent):
    policy = kunit_config_patch_policy()
    if hashlib.sha256(raw).hexdigest() != policy["base_after_integrity_sha256"]:
        raise RuntimeError("SDDC KUnit input is not the reviewed integrity stage")
    patched = apply_reviewed_overlay({policy["target"]: raw}, policy, scratch_parent)[policy["target"]]
    if hashlib.sha256(patched).hexdigest() != policy["patched_sha256"]:
        raise RuntimeError("SDDC KUnit configuration result differs")
    before, after = raw.decode("utf-8"), patched.decode("utf-8")
    expected = before
    for name in policy["changed_cases"]:
        case = r"static void " + name + r"\(.*?\n\}"
        old, new = re.findall(case, expected, re.S), re.findall(case, after, re.S)
        if (len(old) != 1 or len(new) != 1 or new[0] == old[0] or
                re.search(r"\b(?:kunit_skip|KUNIT_SKIP)\s*\(", new[0])):
            raise RuntimeError("Invalid SDDC KUnit overlay test body: " + name)
        expected = expected.replace(old[0], new[0], 1)
    if expected != after:
        raise RuntimeError("SDDC KUnit overlay changes more than its reviewed test bodies")
    names = re.findall(r"\bKUNIT_CASE\((\w+)\)", before)
    if (len(names) != policy["state_cases"] or len(set(names)) != len(names) or
            re.findall(r"\bKUNIT_CASE\((\w+)\)", after) != names):
        raise RuntimeError("SDDC KUnit overlay changes or skips the declared cases")
    return patched, policy


def integrity_installed_hashes(profile):
    zms = zms_bio_patch_policy(profile)
    hashes = {name: values["patched_sha256"] for name, values in zms["files"].items()}
    if not CRYSTAL_PROFILES[profile]["sddc"]:
        return hashes
    if profile == "crystal-lz4kds-test":
        test = kunit_config_patch_policy()
        return {**hashes, test["target"]: test["patched_sha256"]}
    if profile not in COMBINED_PROFILES:
        integrity = integrity_patch_policy()
        return {**hashes, integrity["source_file"]: integrity["patched_sha256"]}
    stats = stats_patch_policy()
    opt = zms_opt_patch_policy()
    opt_hashes = {name: values["patched_sha256"] for name, values in opt["files"].items()}
    w5 = wave5_hotpath_patch_policy()
    w5_hashes = {name: values["patched_sha256"] for name, values in w5["files"].items()}
    return {**{name: values["after_stats_sha256"] for name, values in stats["files"].items()},
            **hashes, **opt_hashes, **w5_hashes}


def stage2_profiles(profile):
    if profile not in PROFILE_CHOICES:
        raise ValueError("Unknown efficiency profile: " + profile)
    if profile == "baseline":
        return ()
    if profile == IDLE_PROFILE:
        return ("kcompressd", "le9uo", "cpuidle-refinement")
    if profile == COMBINED_PROFILE:
        return ("kcompressd", "le9uo")
    return ("kcompressd",) if profile in CRYSTAL_PROFILES else (profile,)


def stage2_profile(profile):
    """Compatibility helper for callers that only accept one follow-up patch."""
    values = stage2_profiles(profile)
    if len(values) > 1:
        raise ValueError("Use the ordered stage2_profiles helper for a combined profile")
    return values[0] if values else "baseline"


def crystal_configuration(profile):
    settings = CRYSTAL_PROFILES[profile]
    values = {name: "n" for name in [
        "ZRAM", "ZSWAP", "CRYSTAL_HYBRIDSWAP_SDDC_ZMS_NATIVE",
        "CRYSTAL_HYBRIDSWAP_ZRAM_PIN_SIZE", "CRYSTAL_HYBRIDSWAP_ZRAM_MULTI_COMP",
        "CRYSTAL_HYBRIDSWAP_LEGACY_EMPTY_APIS", "CRYSTAL_HYBRIDSWAP_LEGACY_SWAPD_MEMCGS_PARAM",
        "CRYSTAL_HYBRIDSWAP_ERM_AVAIL_BUFFER_DEFAULT_ON",
    ]}
    values.update({name: "y" for name in [
        "ZSMALLOC", "ARM64_4K_PAGES", "CRYSTAL_HYBRIDSWAP",
        "CRYSTAL_HYBRIDSWAP_ZRAM_WRITEBACK", "CRYSTAL_HYBRIDSWAP_ZRAM_TRACK_ENTRY_ACTIME",
    ]})
    values.update({
        "CRYPTO_LZ4KD": "n" if settings["sddc"] else "y",
        "CRYSTAL_HYBRIDSWAP_SDDC": "y" if settings["sddc"] else "n",
        "CRYSTAL_HYBRIDSWAP_SDDC_LZ4KD": "y" if settings["sddc"] else "n",
        "CRYSTAL_HYBRIDSWAP_SDDC_KUNIT_TEST": "y" if settings["kunit"] else "n",
        "CRYSTAL_HYBRIDSWAP_ZRAM_LOCK_DEF_COMP": "y" if settings["lock"] else "n",
        "CRYSTAL_HYBRIDSWAP_ZRAM_DEF_COMP": '"' + settings["compressor"] + '"',
    })
    if settings["kunit"]:
        values["KUNIT"] = "y"
    return values


def unexpected_sddc_options(actual, profile):
    allowed = {"CONFIG_" + name + "=y" for name, value in crystal_configuration(profile).items()
               if value == "y" and "SDDC" in name} if profile in CRYSTAL_PROFILES else set()
    return [line for line in actual if re.fullmatch(r"CONFIG_.*(?:LZ4KDS|SDDC).*=[ym]", line)
            and line not in allowed]


def crystal_configuration_errors(actual, profile):
    values = dict(line[len("CONFIG_"):].split("=", 1) for line in actual if line.startswith("CONFIG_"))
    errors = []
    for name, expected in crystal_configuration(profile).items():
        # Kconfig may omit disabled child symbols entirely when their parent is off.
        if values.get(name, "n") != expected:
            errors.append(f"CONFIG_{name} must be {expected}, found {values.get(name, 'n')}")
    errors.extend("Unexpected SDDC option: " + line for line in unexpected_sddc_options(actual, profile))
    return errors


def kunit_boot_errors(actual, profile):
    """Declarations alone do not run KUnit when its default is disabled."""
    if profile != "crystal-lz4kds-test":
        return []
    values = [line[len('CONFIG_CMDLINE="'):-1].split() for line in actual
              if line.startswith('CONFIG_CMDLINE="') and line.endswith('"')]
    if len(values) != 1:
        return ["The SDDC test requires one explicit kernel command line"]
    expected = {"kunit.enable": "1", "kunit.filter_glob": "crystal-sddc-*"}
    return ["The SDDC test requires exactly one " + name + "=" + value
            for name, value in expected.items()
            if [word for word in values[0] if word.startswith(name + "=")] != [name + "=" + value]]


def source_manifest(profile):
    settings = CRYSTAL_PROFILES[profile]
    manifest = json.loads((HERE / "source-manifest.json").read_text(encoding="utf-8"))
    if manifest["commit"] != PIN:
        raise RuntimeError("Unreviewed Crystal source revision")
    if settings["sddc"]:
        extra = json.loads((HERE / "sddc-source-manifest.json").read_text(encoding="utf-8"))
        if extra["commit"] != PIN or extra["repository"] != manifest["repository"]:
            raise RuntimeError("SDDC source does not match the pinned Crystal revision")
        if manifest["files"].keys() & extra["files"].keys():
            raise RuntimeError("SDDC manifest overwrites an existing Crystal import")
        manifest["files"].update(extra["files"])
    return manifest


def integrate(kernel, report, profile="crystal"):
    settings = CRYSTAL_PROFILES[profile]
    manifest = source_manifest(profile)
    pending = {}
    for name, expected in manifest["files"].items():
        target = (kernel / name).resolve()
        source = (HERE / "source" / name).resolve()
        if not target.is_relative_to(kernel) or not source.is_relative_to(HERE / "source"):
            raise RuntimeError("Crystal source path escapes its tree")
        if target.exists():
            raise RuntimeError("Preserve the existing Crystal destination: " + name)
        raw = source.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise RuntimeError("Crystal source digest differs: " + name)
        pending[name] = raw

    integrity, stats, kunit_config = None, None, None
    zms_policy = zms_stats_patch_policy()
    zms_name = zms_policy["source_file"]
    pending[zms_name] = apply_reviewed_overlay(
        {zms_name: pending[zms_name]}, zms_policy, kernel)[zms_name]
    if hashlib.sha256(pending[zms_name]).hexdigest() != zms_policy["patched_sha256"]:
        raise RuntimeError("ZMS exact-stat result differs")
    if settings["sddc"]:
        name = SDDC_INTEGRITY["source_file"]
        pending[name], integrity = apply_integrity_patch(pending[name], kernel)
        codec_tests = pending[DRIVER + "/sddc/crystal_sddc_codec_test.c"].decode("utf-8")
        if len(re.findall(r"\bKUNIT_CASE\(", codec_tests)) != integrity["expected_codec_cases"]:
            raise RuntimeError("Unexpected SDDC codec KUnit case count")
        if profile in COMBINED_PROFILES:
            stats = apply_stats_patch(pending, kernel)
        if settings["kunit"]:
            pending[name], kunit_config = apply_kunit_config_patch(pending[name], kernel)

    # The vendor hook already accepts this enum in 6.6.89, but its definition
    # is private to vmscan.c. Do not change that exported hook or a core layout.
    vmscan = (kernel / "mm/vmscan.c").read_text(encoding="utf-8")
    enum = re.search(r"enum scan_balance\s*\{([^}]+)\};", vmscan)
    names = re.findall(r"\bSCAN_[A-Z]+\b", enum[1]) if enum else []
    if names != ["SCAN_EQUAL", "SCAN_FRACT", "SCAN_ANON", "SCAN_FILE"]:
        raise RuntimeError("Unexpected OEM scan_balance definition")
    hook = (kernel / "include/trace/hooks/vmscan.h").read_text(encoding="utf-8")
    if "TP_PROTO(enum scan_balance *scan_type)" not in hook:
        raise RuntimeError("Unexpected OEM scan-type hook signature")

    # Resolve the charging gate through the public power-supply API rather
    # than importing an unrelated private symbol resolver.
    name = DRIVER + "/zram_drv.c"
    text = pending[name].decode("utf-8")
    anchor = "#include <linux/sysms_finder.h>\n"
    if text.count(anchor) != 1:
        raise RuntimeError("Crystal unused-header adaptation anchor differs")
    text = text.replace(anchor, "#include <linux/power_supply.h>\n")
    anchor = "static bool zram_zms_gc_should_run(const struct zms_stats *stats)\n"
    if text.count(anchor) != 1 or text.count("check_charging_state()") != 1:
        raise RuntimeError("Crystal charging-gate adaptation anchor differs")
    charging = """static bool crystal_battery_charging(void)
{
\tstruct power_supply *battery;
\tunion power_supply_propval status;
\tint ret;

\tbattery = power_supply_get_by_name("battery");
\tif (!battery)
\t\treturn false;
\tret = power_supply_get_property(battery, POWER_SUPPLY_PROP_STATUS, &status);
\tpower_supply_put(battery);
\treturn !ret && (status.intval == POWER_SUPPLY_STATUS_CHARGING ||
\t\t       status.intval == POWER_SUPPLY_STATUS_FULL);
}

"""
    text = text.replace(anchor, charging + anchor).replace("check_charging_state()", "crystal_battery_charging()")
    anchor = "INIT_DELAYED_WORK(&zram->zms_gc_periodic_work,"
    if text.count(anchor) != 1:
        raise RuntimeError("Crystal periodic-GC adaptation anchor differs")
    text = text.replace(anchor, "INIT_DEFERRABLE_WORK(&zram->zms_gc_periodic_work,")
    pending[name] = text.encode("utf-8")
    if stats and hashlib.sha256(pending[name]).hexdigest() != stats["platform_driver_sha256"]:
        raise RuntimeError("Combined Crystal driver platform-adaptation digest differs")

    bio_policy = zms_bio_patch_policy(profile)
    bio_sources = {name: pending[name] for name in bio_policy["files"]}
    for name, raw in bio_sources.items():
        if hashlib.sha256(raw).hexdigest() != bio_policy["files"][name]["before_sha256"]:
            raise RuntimeError("Unreviewed ZMS backing BIO input: " + name)
    bio_patched = apply_reviewed_overlay(bio_sources, bio_policy, kernel)
    for name, raw in bio_patched.items():
        if hashlib.sha256(raw).hexdigest() != bio_policy["files"][name]["patched_sha256"]:
            raise RuntimeError("ZMS backing BIO result differs: " + name)
    pending.update(bio_patched)

    if profile in COMBINED_PROFILES:
        opt_policy = zms_opt_patch_policy()
        opt_sources = {name: pending[name] for name in opt_policy["files"]}
        for name, raw in opt_sources.items():
            if hashlib.sha256(raw).hexdigest() != opt_policy["files"][name]["before_sha256"]:
                raise RuntimeError("Unreviewed ZMS optimization input: " + name)
        opt_patched = apply_reviewed_overlay(opt_sources, opt_policy, kernel)
        for name, raw in opt_patched.items():
            if hashlib.sha256(raw).hexdigest() != opt_policy["files"][name]["patched_sha256"]:
                raise RuntimeError("ZMS optimization result differs: " + name)
        pending.update(opt_patched)

        w5_policy = wave5_hotpath_patch_policy()
        w5_sources = {name: pending[name] for name in w5_policy["files"]}
        for name, raw in w5_sources.items():
            if hashlib.sha256(raw).hexdigest() != w5_policy["files"][name]["before_sha256"]:
                raise RuntimeError("Unreviewed Crystal Wave 5 input: " + name)
        w5_patched = apply_reviewed_overlay(w5_sources, w5_policy, kernel)
        for name, raw in w5_patched.items():
            if hashlib.sha256(raw).hexdigest() != w5_policy["files"][name]["patched_sha256"]:
                raise RuntimeError("Crystal Wave 5 result differs: " + name)
        pending.update(w5_patched)

    # Keep the native comparison and the two explicit SDDC variants distinct,
    # including after a later config merge. No host reconstruction is imported.
    name = DRIVER + "/zcomp.c"
    text = pending[name].decode("utf-8")
    anchor = '#include "zcomp.h"\n'
    if text.count(anchor) != 1:
        raise RuntimeError("Crystal compressor guard anchor differs")
    if not settings["sddc"]:
        guard = """
#if IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC) || \\
    IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC_LZ4KD) || \\
    IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC_ZMS_NATIVE)
#error "The PLQ110 Crystal candidate requires SDDC and LZ4KDS disabled"
#endif
"""
    else:
        guard = """
#if !IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC) || \\
    !IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC_LZ4KD) || \\
    !IS_ENABLED(CONFIG_ARM64_4K_PAGES)
#error "The explicit PLQ110 LZ4KDS profile requires SDDC, its private codec and 4K pages"
#endif
#if IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC_ZMS_NATIVE)
#error "This PLQ110 LZ4KDS trial requires flatten-to-ordinary ZMS writeback"
#endif
"""
        condition = "!" if settings["kunit"] else ""
        # The idle refinement must not change any Crystal installed byte.
        guard_profile = COMBINED_PROFILE if profile in COMBINED_PROFILES else profile
        guard += (f"#if {condition}IS_ENABLED(CONFIG_CRYSTAL_HYBRIDSWAP_SDDC_KUNIT_TEST)\n"
                  f'#error "Unexpected SDDC KUnit selection for {guard_profile}"\n#endif\n')
    pending[name] = text.replace(anchor, anchor + guard).encode("utf-8")

    links = {
        "drivers/Kconfig": '\nsource "' + DRIVER + '/Kconfig"\n',
        "drivers/Makefile": "\nobj-$(CONFIG_CRYSTAL_HYBRIDSWAP) += crystalfrostwork/\n",
    }
    for name, addition in links.items():
        raw = (kernel / name).read_bytes()
        if b"crystalfrostwork" in raw:
            raise RuntimeError("Preserve existing Crystal build linkage")
        pending[name] = raw + addition.encode("ascii")
    parent = "drivers/crystalfrostwork/Makefile"
    if (kernel / parent).exists():
        raise RuntimeError("Preserve the existing Crystal parent Makefile")
    pending[parent] = b"# SPDX-License-Identifier: GPL-2.0\nobj-$(CONFIG_CRYSTAL_HYBRIDSWAP) += crystal_hybridswap/\n"

    written = {}
    for name, raw in pending.items():
        target = kernel / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        written[name] = hashlib.sha256(raw).hexdigest()
    result = {
        "source_repository": manifest["repository"], "source_commit": PIN, "profile": profile,
        "source_sha256": manifest["files"], "installed_sha256": written,
        "adaptations": ["Use public power-supply API for the charging gate; no private symbol finder",
                        "Make periodic GC deferrable while retaining PM, charging and dirty-flush paths",
                        "Apply an explicit compile-time policy guard for " + profile,
                        "Use the pinned private LZ4KDS codec" if settings["sddc"] else
                        "Use the existing Crypto API pure LZ4KD implementation",
                        "Validate the unchanged OEM scan enum and hook signature"],
        "configuration": crystal_configuration(profile),
        "native_sddc_zms": False, "sddc_kunit_requested": settings["kunit"],
        "sddc_integrity_patch": integrity,
        "zms_exact_stats_patch": zms_policy,
        "zms_bio_patch": bio_policy,
        "excluded": ["proprietary framework", "hardware overrides", "module overlay", "sidecar allocator",
                     "native SDDC-to-ZMS"] + ([] if settings["sddc"] else
                                               ["SDDC implementation objects", "private delta codec objects"]),
        "passed": True, "build_verified": False, "runtime_verified": False,
    }
    if stats:
        result["sddc_stats_patch"] = stats
    if kunit_config:
        result["sddc_kunit_config_patch"] = kunit_config
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
