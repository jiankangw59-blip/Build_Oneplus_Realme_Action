"""Install the frame policy without changing exported kernel structure layouts."""
import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent


def install(kernel, for_kunit=False):
    version = (kernel / "Makefile").read_text(encoding="utf-8")
    if "VERSION = 6\n" not in version or "PATCHLEVEL = 6\n" not in version:
        raise SystemExit("This port requires a 6.6 ARM64 kernel")
    root = kernel / "kernel/sched"
    if not for_kunit and not (root / "ace6_thread_affinity.c").is_file():
        raise SystemExit("Install the reviewed thread affinity and Scene event backend first")
    destination = root / "frame_policy"
    destination.mkdir(exist_ok=True)
    for name in ("Kconfig", "Makefile", "frame_policy.c", "frame_control.h", "frame_policy_uapi.h",
                 "fas_control.h", "fas_tuning_uapi.h", "fas_frames.h", "fas_task_load.h",
                 "frame_policy_kunit.h", "frame_rate.h", "game_constraints.h",
                 "scene_policy.h", "scene_policy_uapi.h", "scene_policy_kunit.h",
                 "scene_aux.c", "scene_aux.h", "scene_aux_uapi.h", "scene_aux_policy.h",
                 "scene_aux_plan.h",
                 "scene_limiter_feedback.h", "scene_event_feedback.h",
                 "scene_gpu_aux.c", "scene_gpu_aux.h",
                 "scene_activity_profiles.h"):
        shutil.copyfile(HERE / name, destination / name)
    for name in ("scene_activity_policy.h", "scene_activity_backend.h",
                 "scene_activity_backend.c", "scene_activity_load.h"):
        shutil.copyfile(HERE.parent / "thread_affinity" / name, destination / name)
    shutil.copyfile(HERE / "frame_policy.h", root / "frame_policy.h")
    additions = {
        kernel / "init/Kconfig": 'source "kernel/sched/frame_policy/Kconfig"',
        root / "Makefile": "obj-$(CONFIG_FRAME_POLICY) += frame_policy/",
        kernel / "arch/arm64/configs/gki_defconfig": "CONFIG_FRAME_POLICY=y",
    }
    for path, line in additions.items():
        text = path.read_text(encoding="utf-8")
        if line not in text.splitlines():
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text.rstrip() + "\n" + line + "\n")
    if not for_kunit:
        sys_c = kernel / "kernel/sys.c"
        sys_text = sys_c.read_text(encoding="utf-8")
        if "frame_policy_try_prctl(" not in sys_text:
            inc_anchor = "#include <linux/prctl.h>\n"
            inc_line = (
                "#ifdef CONFIG_FRAME_POLICY\n"
                '#include "sched/frame_policy/frame_policy_uapi.h"\n'
                "extern long frame_policy_try_prctl(int option, unsigned long arg2,\n"
                "\t\t\t\t   unsigned long arg3, unsigned long arg4,\n"
                "\t\t\t\t   unsigned long arg5);\n"
                "#endif\n"
            )
            seam = "\terror = 0;\n\tswitch (option) {\n"
            hook = (
                "#ifdef CONFIG_FRAME_POLICY\n"
                "\tif (unlikely(option == FP_PRCTL_OPEN_FD)) {\n"
                "\t\tlong fp_rc = frame_policy_try_prctl(option, arg2, arg3, arg4, arg5);\n"
                "\t\tif (fp_rc != -ENOSYS)\n"
                "\t\t\treturn fp_rc;\n"
                "\t}\n"
                "#endif\n"
            )
            if sys_text.count(inc_anchor) != 1 or sys_text.count(seam) != 1:
                raise SystemExit("Cannot locate unique prctl seam in kernel/sys.c")
            sys_text = sys_text.replace(inc_anchor, inc_anchor + inc_line, 1)
            sys_text = sys_text.replace(seam, hook + seam, 1)
            with open(sys_c, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(sys_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--for-kunit", action="store_true",
                        help="Install without the Android event provider for isolated kernel tests")
    args = parser.parse_args()
    install(args.kernel, args.for_kunit)
