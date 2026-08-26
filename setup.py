from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext
from setuptools.command.sdist import sdist

try:
    from setuptools.command.bdist_wheel import bdist_wheel
except ImportError:  # pragma: no cover
    from wheel.bdist_wheel import bdist_wheel

ROOT = Path(__file__).resolve().parent


def generate_payload() -> None:
    from pack import encrypt_payload

    encrypt_payload(os.environ.get("MYPKG_CUSTOMER", "default-dev"))


def find_mingw_gcc() -> Path | None:
    env = os.environ.get("MINGW_GCC")
    if env and Path(env).is_file():
        return Path(env)
    which = shutil.which("gcc")
    if which:
        return Path(which)
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "Nuitka"
    if local.is_dir():
        hits = sorted(local.rglob("gcc.exe"))
        if hits:
            return hits[-1]
    return None


def has_msvc() -> bool:
    return shutil.which("cl") is not None


def gcc_style_args() -> tuple[list[str], list[str]]:
    args = ["-O2", "-fvisibility=hidden", "-fno-asynchronous-unwind-tables"]
    if sys.platform == "win32":
        args += ["-DMS_WIN64"]
    if os.environ.get("MYPKG_HARDEN", "1") != "0":
        args += ["-DMYPKG_HARDEN=1"]
    link = [] if sys.platform == "darwin" else ["-Wl,-s"]
    return args, link


def msvc_style_args() -> tuple[list[str], list[str]]:
    args = ["/O2", "/nologo", "/wd4996"]
    if os.environ.get("MYPKG_HARDEN", "1") != "0":
        args += ["/DMYPKG_HARDEN=1"]
    return args, ["/DEBUG:NONE"]


class BuildExtProtect(build_ext):
    def finalize_options(self) -> None:
        if sys.platform == "win32" and not has_msvc():
            gcc = find_mingw_gcc()
            if gcc:
                os.environ["PATH"] = str(gcc.parent) + os.pathsep + os.environ.get("PATH", "")
                self.compiler = "mingw32"
        super().finalize_options()

    def get_libraries(self, ext):
        # MinGW/setuptools would link python311; stable ABI needs python3.dll.
        if sys.platform == "win32":
            libs = [lib for lib in (ext.libraries or []) if not re.fullmatch(r"python3\d+_d?", str(lib))]
            if "python3" not in libs:
                libs.append("python3")
            return libs
        return super().get_libraries(ext)

    def build_extensions(self) -> None:
        ctype = getattr(self.compiler, "compiler_type", "")
        if ctype == "msvc":
            cargs, largs = msvc_style_args()
        else:
            cargs, largs = gcc_style_args()
        py_libs = os.path.join(sys.base_prefix, "libs")
        for ext in self.extensions:
            ext.extra_compile_args = cargs
            ext.extra_link_args = largs
            if sys.platform == "win32" and py_libs not in (ext.library_dirs or []):
                ext.library_dirs = list(ext.library_dirs or []) + [py_libs]
        super().build_extensions()

    def run(self) -> None:
        generate_payload()
        self.force = True
        super().run()


class BdistWheelProtect(bdist_wheel):
    def finalize_options(self) -> None:
        super().finalize_options()
        self.py_limited_api = "cp38"

    def get_tag(self):
        _impl, _abi, plat = super().get_tag()
        return "cp38", "abi3", plat

    def run(self) -> None:
        super().run()
        dist_dir = getattr(self, "dist_dir", "dist")
        for name in os.listdir(dist_dir):
            if name.endswith(".whl"):
                _strip_sources_from_wheel(os.path.join(dist_dir, name))


def _strip_sources_from_wheel(path: str) -> None:
    import zipfile

    src = Path(path)
    tmp = src.with_suffix(".strip.whl")
    changed = False
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(tmp, "w") as zout:
        for item in zin.infolist():
            name = item.filename.replace("\\", "/")
            if name.endswith(".py") and ".dist-info/" not in name:
                changed = True
                continue
            zout.writestr(item, zin.read(item.filename))
    if changed:
        os.replace(tmp, src)
    elif tmp.exists():
        tmp.unlink()


class NoSdist(sdist):
    def run(self) -> None:
        if os.environ.get("MYPKG_ALLOW_SDIST") == "1":
            return super().run()
        raise RuntimeError("sdist is disabled; ship platform wheels only")


core = Extension(
    "mypkg",
    sources=["native.c"],
    include_dirs=["."],
    py_limited_api=True,
    define_macros=[("Py_LIMITED_API", "0x03080000")],
)

CMDCLASS = {
    "build_ext": BuildExtProtect,
    "sdist": NoSdist,
    "bdist_wheel": BdistWheelProtect,
}


def poetry_build(setup_kwargs: dict) -> None:
    setup_kwargs.update(
        ext_modules=[core],
        cmdclass=CMDCLASS,
        zip_safe=False,
        python_requires=">=3.8,<3.13",
    )


if __name__ == "__main__":
    setup(
        name="aaaaasen-hello",
        version="0.1.0",
        python_requires=">=3.8,<3.13",
        ext_modules=[core],
        cmdclass=CMDCLASS,
        zip_safe=False,
    )
