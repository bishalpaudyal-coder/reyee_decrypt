#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReyeeOS (Ruijie) 固件/配置 自适应解密提取工具 —— 支持固件 v1/v2 加密 + 配置备份 AES 加密

用法:
    python3 reyee_decrypt.py <输入> [输出目录]

<输入> 可以是（自动识别类型）:
    1) 固件 tar 包      ..._with_boot_encrypto_v1.tar.gz / .tgz
    2) 固件解压目录      ..._with_boot_encrypto_v1/
    3) 加密 install bin  ..._install_encrypto_v1.bin 或 u-boot-*_encrypto_v2
    4) 配置备份文件      backup-*.tar.gz（内容是 AES-Salted 密文，非真 tar）

产物写入:  默认 <输入同名>_decrypt/，或用第二个参数指定输出目录
- 固件:    解密后的镜像/u-boot + 解包出的根文件系统
- 配置备份: 解密出 config/ 配置目录，并恢复明文口令到 passwords.txt / summary 的“恢复的口令”节

依赖安装:
    pip3 install pycryptodome            # 必需: v2 与配置备份的 AES 解密
    pip3 install PySquashfsImage         # 必需: squashfs 解包（纯 Python，跨平台，不依赖 unsquashfs）

仓库: https://github.com/ejfkdev/reyee_decrypt
"""

import os, sys, re, glob, base64, hashlib, shutil, tarfile, io, argparse, struct, datetime, subprocess

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.exit("[!] 需要 pycryptodome:  pip install pycryptodome")

# -----------------------------------------------------------------------------
# 加密方案常量（从固件逆向得到）
# -----------------------------------------------------------------------------
MAGIC_V1 = b"upgrade_crypt_v1!@2021"
MAGIC_V2 = b"upgrade_crypt_v2!@2023"

V2_KEY = b"BR0khBR0khsHi4MkNGrJ421Yf&j8ceh6"          # v2 AES-256-CBC 口令
V2_ITER = 2023

# v1 流密码 LFSR 初始状态（rg-upgrade-crypto .data 0x411A28/0x411A2C）
V1_KEY  = [1, 0, 0, 0, 1, 0, 1, 0]

SQUASHFS_MAGIC = b"hsqs"                             # squashfs 超块魔数

# 配置备份 / 口令加密（config_encrypto / rg_crypto -t B 与 -t C 共用这把密钥）
CONFIG_KEY = b"RjYkhwzx$2018!"
SALTED_B64_PREFIX = b"U2FsdGVkX1"                   # base64("Salted__") 前缀，用于识别 AES 密文

# Ruijie "Type 7"（思科同款可逆异或，用于 RG-NBS/RGOS CLI；ReyeeOS 少见）
TYPE7_MAGIC = "*@##Wxf^cOurGer*mArKLe%aIRwolf&^StarRdH#"

# 常见口令字段名（大小写不敏感）
PASSWORD_FIELD_RE = re.compile(
    r'"(password|passwd|key|psk|secret|secretKey|adminpass|adminPass|userpassword|userPassword|wpaKey)"\s*:\s*"([^"]*)"',
    re.I,
)


# -----------------------------------------------------------------------------
# v1: 自逆 XOR 流密码（rg-upgrade-crypto / sub_400B54）
# -----------------------------------------------------------------------------
def v1_crypt(data: bytes) -> bytes:
    key = list(V1_KEY)
    out = bytearray(len(data))
    for i, b in enumerate(data):
        newbit = (key[0] + key[4] + key[5] + key[6]) & 1
        # 左移 + 反馈: [k1,k2,k3,k4,k5,k6,k6,newbit]
        key = [key[1], key[2], key[3], key[4], key[5], key[6], key[6], newbit]
        ks = 0
        for k in range(8):
            ks |= key[k] << k
        out[i] = b ^ ks
    return bytes(out)


# -----------------------------------------------------------------------------
# v2: AES-256-CBC, EVP_BytesToKey(EVP_md5, salt, iter=2023)
# -----------------------------------------------------------------------------
def evp_bytes_to_key(pw: bytes, salt: bytes, count: int, klen: int = 32, ilen: int = 16):
    out = b""
    prev = b""
    addmd = False
    while len(out) < klen + ilen:
        h = hashlib.md5()
        if addmd:
            h.update(prev)
        h.update(pw)
        h.update(salt)
        d = h.digest()
        for _ in range(1, count):
            d = hashlib.md5(d).digest()
        prev = d
        out += d
        addmd = True
    return out[:klen], out[klen:klen + ilen]


def v2_decrypt(blob: bytes) -> bytes:
    nl = blob.index(b"\n")
    raw = base64.b64decode(blob[nl + 1:].strip())
    if raw[:8] != b"Salted__":
        raise ValueError("v2 密文缺少 Salted__ 头")
    key, iv = evp_bytes_to_key(V2_KEY, raw[8:16], V2_ITER)
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(raw[16:])
    pad = pt[-1]
    if 1 <= pad <= 16:
        pt = pt[:-pad]
    return pt


def decrypt_file(raw: bytes):
    """按魔数自动判定是 v1/v2/未加密，返回 (类型, 解密后字节). 未识别返回 (None, raw)."""
    if raw.startswith(MAGIC_V1):
        return "v1", v1_crypt(raw[len(MAGIC_V1):])
    if raw.startswith(MAGIC_V2):
        return "v2", v2_decrypt(raw)
    return None, raw


# -----------------------------------------------------------------------------
# 配置备份 / 口令解密（config_encrypto / rg_crypto -t B / -t C 共用 RjYkhwzx$2018!）
# -----------------------------------------------------------------------------
def aes_cbc_decrypt_salted(blob: bytes, key: bytes, klen: int, count: int = 1) -> bytes:
    """blob = Salted__(8) + salt(8) + ciphertext；EVP_BytesToKey(MD5)+AES-CBC 解密并去 PKCS7 填充."""
    salt = blob[8:16]
    dkey, iv = evp_bytes_to_key(key, salt, count, klen, 16)
    pt = AES.new(dkey, AES.MODE_CBC, iv).decrypt(blob[16:])
    pad = pt[-1]
    if 1 <= pad <= 16:
        pt = pt[:-pad]
    return pt


def ruijie_type7_decrypt(hexstr: str):
    """Ruijie Type-7（前两字节为 key 偏移，其余按字节与固定 magic 异或）."""
    if len(hexstr) % 2 or len(hexstr) < 4 or len(hexstr) > 52:
        return None
    try:
        start = int(hexstr[0:2], 16)
        out = ""
        for i in range((len(hexstr) - 2) // 2):
            c = int(hexstr[2 + i * 2:4 + i * 2], 16) ^ ord(TYPE7_MAGIC[start + i])
            if c < 32 or c > 126:
                return None
            out += chr(c)
        return out
    except Exception:
        return None


def decrypt_config_backup(path: str, out_dir: str):
    """解密配置备份（外层 AES，自动尝试 128/256 位），成功写入 config/ 目录并返回说明."""
    raw = open(path, "rb").read()
    try:
        blob = base64.b64decode(raw)
    except Exception as e:
        return None, f"base64 解码失败: {e}"
    if blob[:8] != b"Salted__":
        return None, "非 Salted__ 密文"

    for klen in (16, 32):
        try:
            pt = aes_cbc_decrypt_salted(blob, CONFIG_KEY, klen)
        except Exception:
            continue
        # 配置备份解密后应是 gzip tar；口令字段可能是短明文，单独在 recover_passwords 处理
        if pt[:2] == b"\x1f\x8b" or pt[:5] == b"ustar":
            cfg_dir = os.path.join(out_dir, "config")
            os.makedirs(cfg_dir, exist_ok=True)
            gz = os.path.join(out_dir, "images", os.path.basename(path) + ".decrypted")
            os.makedirs(os.path.dirname(gz), exist_ok=True)
            open(gz, "wb").write(pt)
            # gzip tar 或普通 tar 解包
            try:
                with tarfile.open(gz, "r:gz") as t:
                    safe_tar_extract(t, cfg_dir)
            except tarfile.ReadError:
                with tarfile.open(gz, "r:*") as t:
                    safe_tar_extract(t, cfg_dir)
            return cfg_dir, f"AES-{klen * 8}-CBC → gzip tar"
    return None, "AES 解密未命中（密钥或位宽不符）"


def safe_tar_extract(t: tarfile.TarFile, dest: str):
    """安全解 tar：拒绝目录穿越(..)/绝对路径，且写文件前用 realpath 校验父目录仍在 dest 内，
    防止"先解出软链、再经软链写文件"把内容写到目标目录之外（覆盖本机文件）。"""
    dest = os.path.realpath(dest)
    os.makedirs(dest, exist_ok=True)
    for m in t.getmembers():
        # 1) 规范化路径：去绝对前缀/盘符，拆组件，拒绝 ..
        name = re.sub(r"^(/|[A-Za-z]:[\\/])", "", m.name).replace("\\", "/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            print(f"      [!] 跳过目录穿越项: {m.name}")
            continue
        target = os.path.join(dest, *parts)
        parent = os.path.dirname(target)

        if m.isdir():
            os.makedirs(target, exist_ok=True)
        elif m.issym():
            # 软链本身无害（不跟随）；目标可绝对/越界，仅创建符号链接对象
            os.makedirs(parent, exist_ok=True)
            try:
                os.symlink(m.linkname, target)
            except OSError:
                pass
        elif m.isfile() or m.islnk():
            # 2) 写文件/硬链前，先解析真实的父目录，确认仍在 dest 内（防软链逃逸）
            rp = os.path.realpath(parent)
            if rp != dest and not rp.startswith(dest + os.sep):
                print(f"      [!] 跳过经软链逃逸的文件: {m.name}")
                continue
            os.makedirs(parent, exist_ok=True)
            src = t.extractfile(m)
            if src is None:
                continue
            with src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
        # 其它（设备节点/fifo/socket）一律跳过


def recover_passwords(config_dir: str, out_dir: str):
    """扫描解包后的配置，恢复明文口令。返回 [(文件, 类型, 明文)] 并写 passwords.txt."""
    PW_NAMES = re.compile(
        r"^(password|passwd|key|psk|secret|secretkey|adminpass|userpassword|userPassword|wpaKey)$", re.I
    )
    results = []
    for root, _, files in os.walk(config_dir):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                txt = open(p, "r", errors="ignore").read()
            except Exception:
                continue
            rel = os.path.relpath(p, config_dir)
            # 1) 所有 AES(Salted__) 密文
            for m in re.finditer(r'U2FsdGVkX1[A-Za-z0-9+/=]{12,}', txt):
                try:
                    blob = base64.b64decode(m.group(0))
                except Exception:
                    continue
                for klen in (16, 32):
                    try:
                        pt = aes_cbc_decrypt_salted(blob, CONFIG_KEY, klen)
                    except Exception:
                        continue
                    # echo 引入的尾部换行/空字符要去掉，否则 `\n` 会被当成不可打印
                    pt = pt.rstrip(b"\x00\r\n\t ")
                    if len(pt) >= 1 and all(32 <= c <= 126 for c in pt):
                        results.append((rel, "aes", pt.decode("utf-8", "replace")))
                        break
            # 2) 口令字段里的明文 / Type-7（只在口令字段内找，避免把时间戳/ID 误判成 Type-7）
            for pat in (r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"([^"]*)"',
                        r"option\s+([A-Za-z_][A-Za-z0-9_]*)\s+'([^']*)'"):
                for fld, val in re.findall(pat, txt):
                    if not PW_NAMES.match(fld):
                        continue
                    if not val or val.startswith("U2FsdGVkX1"):
                        continue  # AES 已在上面处理
                    if len(val) >= 4 and len(val) <= 52 and len(val) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", val):
                        pl = ruijie_type7_decrypt(val)
                        if pl and len(pl) >= 2:
                            results.append((rel, "type7[" + fld + "]", pl))
                            continue
                    results.append((rel, "plain[" + fld + "]", val))

    # 去重（保持顺序）
    seen, uniq = set(), []
    for r in results:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    results = uniq

    if results:
        lines = ["# 恢复出的口令", ""]
        for rel, kind, val in results:
            lines.append(f"{rel}\t[{kind}]\t{val}")
        open(os.path.join(out_dir, "passwords.txt"), "w").write("\n".join(lines) + "\n")
    return results


# -----------------------------------------------------------------------------
# 解包: 对解密后的镜像判别格式并抽出根文件系统
# -----------------------------------------------------------------------------
def is_tar(path: str) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except Exception:
        return False


def find_squashfs_offset(data: bytes) -> int:
    """在拼接镜像里找 squashfs 魔数 hsqs（4 字节对齐），找不到返回 -1."""
    for m in re.finditer(SQUASHFS_MAGIC, data):
        if m.start() % 4 == 0:
            return m.start()
    return -1


# squashfs v4 超块压缩算法 id -> 名称
COMP_NAMES = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


def squashfs_info(path: str):
    """纯 Python 读取 squashfs 超块（96 字节），返回信息 dict；非 squashfs 返回 None."""
    try:
        with open(path, "rb") as f:
            d = f.read(96)
        if len(d) < 96 or d[:4] != b"hsqs":
            return None
        (magic, inodes, mkfs_time, block_size, fragments,
         compression, block_log, flags, no_ids, s_major, s_minor,
         root_inode, bytes_used, id_table_start, xattr_id_table_start,
         inode_table_start, directory_table_start, fragment_table_start,
         export_table_start) = struct.unpack_from("<IIIIIHHHHHHQQQQQQQQ", d, 0)
        return {
            "magic": magic, "inodes": inodes, "blocksize": block_size,
            "fragments": fragments, "compression": COMP_NAMES.get(compression, compression),
            "version": f"{s_major}.{s_minor}", "bytes_used": bytes_used,
            "created": datetime.datetime.fromtimestamp(mkfs_time, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception:
        return None


def extract_squashfs(src_path: str, dest_dir: str) -> bool:
    """解包 squashfs：统一用纯 Python 库 PySquashfsImage（不依赖 unsquashfs 命令）."""
    info = squashfs_info(src_path)
    if info:
        print(f"      [squashfs] 压缩={info['compression']} 块大小={info['blocksize']} "
              f"inode={info['inodes']} 版本={info['version']} 创建={info['created']}")

    try:
        from PySquashfsImage import SquashFsImage
        from PySquashfsImage.extract import extract_dir
        os.makedirs(os.path.dirname(dest_dir) or ".", exist_ok=True)
        with SquashFsImage.from_file(src_path) as img:
            extract_dir(img.root, dest_dir, force=True)
        print("      [解包] 方式 = PySquashfsImage（纯 Python）")
        return True
    except ImportError:
        print("      [!] 未找到 PySquashfsImage 库（pip install PySquashfsImage）")
    except Exception as ex:
        print(f"      [!] PySquashfsImage 解包失败: {ex}")
        shutil.rmtree(dest_dir, ignore_errors=True)

    os.makedirs(dest_dir, exist_ok=True)
    shutil.copy2(src_path, os.path.join(dest_dir, "rootfs.squashfs"))
    print("      [!] 解包失败，仅保存 rootfs.squashfs（需要 pip install PySquashfsImage）")
    return False


def process_image(path: str, out_dir: str):
    """处理一个解密后的 install 镜像: 视格式解包出根文件系统, 返回描述字符串列表."""
    notes = []
    base = os.path.basename(path)
    data = open(path, "rb").read()

    # tar 包（OpenWrt sysupgrade: kernel + root + CONTROL）
    if is_tar(path):
        notes.append("镜像格式: sysupgrade tar")
        xdir = os.path.join(out_dir, "images", base + ".tar_extract")
        os.makedirs(xdir, exist_ok=True)
        with tarfile.open(path) as t:
            t.extractall(xdir)
        root_candidates = []
        for dp, _, fns in os.walk(xdir):
            for fn in fns:
                if fn == "root" or fn.endswith(".squashfs"):
                    root_candidates.append(os.path.join(dp, fn))
        if root_candidates:
            notes.append("找到 root (squashfs)")
            extract_squashfs(root_candidates[0], os.path.join(out_dir, "rootfs"))
        else:
            notes.append("tar 内未见 root/squashfs 文件")
        return notes

    # DTB / uImage 或其它拼接镜像 -> 扫 squashfs 魔数
    off = find_squashfs_offset(data)
    if off >= 0:
        sq = os.path.join(out_dir, "images", base + ".squashfs")
        with open(sq, "wb") as f:
            f.write(data[off:])
        notes.append(f"镜像格式: 拼接镜像, squashfs 位于偏移 0x{off:x}")
        extract_squashfs(sq, os.path.join(out_dir, "rootfs"))
    else:
        notes.append("镜像格式: 无内嵌 squashfs（原样保存）")

    return notes


# -----------------------------------------------------------------------------
# 目录树输出
# -----------------------------------------------------------------------------
def _human_size(n: int) -> str:
    v = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024:
            return f"{int(v)} B" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{v:.1f} TB"


def render_tree(root: str) -> str:
    """精简版目录树：跳过 .pkg 临时目录，rootfs 只给统计，不递归枚举海量文件."""
    def counts(d):
        nf = nd = 0
        for _, dirs, files in os.walk(d):
            nf += len(files)
            nd += len(dirs)
        return nf, nd

    lines = [os.path.basename(root.rstrip("/")) + "/"]
    for name in sorted(os.listdir(root)):
        if name == ".pkg":
            continue
        p = os.path.join(root, name)
        if name in ("rootfs", "config") and os.path.isdir(p):
            nf, nd = counts(p)
            lines.append(f"├── {name}/   # 已解包 {nf} 文件 / {nd} 目录（内容从略）")
        elif name == "images" and os.path.isdir(p):
            lines.append("├── images/")
            for fn in sorted(os.listdir(p)):
                fp = os.path.join(p, fn)
                if os.path.isdir(fp):
                    sub = sorted(os.listdir(fp))
                    lines.append(f"│   ├── {fn}/   [{', '.join(sub[:4])}{'…' if len(sub) > 4 else ''}]")
                else:
                    lines.append(f"│   ├── {fn}   ({_human_size(os.path.getsize(fp))})")
        elif os.path.isdir(p):
            lines.append(f"├── {name}/")
        else:
            lines.append(f"├── {name}")
    lines.append("└── summary.txt")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# 主流程
# -----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="ReyeeOS 固件(v1/v2)与配置备份(AES) 自适应解密提取",
        epilog="依赖安装:  pip3 install pycryptodome      (必需: AES 解密)\n"
               "               pip3 install PySquashfsImage   (必需: squashfs 解包，纯 Python 跨平台)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("input", help="tar.gz / 目录 / 加密 bin")
    ap.add_argument("out", nargs="?", default=None, help="输出目录（可选，默认 <输入同名>_decrypt）")
    args = ap.parse_args()

    src = os.path.abspath(args.input)
    if not os.path.exists(src):
        sys.exit(f"[!] 输入不存在: {src}")

    if args.out:
        out_dir = os.path.abspath(args.out)
    else:
        base = os.path.basename(src.rstrip("/"))
        for ext in (".tar.gz", ".tgz", ".bin"):
            if base.endswith(ext):
                base = base[:-len(ext)]
                break
        out_dir = os.path.join(os.path.dirname(src), base + "_decrypt")
    os.makedirs(out_dir, exist_ok=True)
    print(f"[*] 输出目录: {out_dir}")

    def _is_gzip(p):
        try:
            with open(p, "rb") as f:
                return f.read(2) == b"\x1f\x8b"
        except Exception:
            return False

    # 1) 归一化输入（只有真 gzip 的 tar 才解包；AES-base64 的“*.tar.gz”其实是配置备份，按单文件处理）
    work = src
    temp = None
    if os.path.isfile(src):
        if (src.endswith(".tar.gz") or src.endswith(".tgz")) and _is_gzip(src):
            temp = os.path.join(out_dir, ".pkg")
            os.makedirs(temp, exist_ok=True)
            with tarfile.open(src) as t:
                safe_tar_extract(t, temp)
            work = temp
            print(f"[*] 已解包 tar 到临时目录: {temp}")
        else:
            temp = os.path.join(out_dir, ".pkg")
            os.makedirs(temp, exist_ok=True)
            shutil.copy2(src, os.path.join(temp, os.path.basename(src)))
            work = temp
    elif os.path.isdir(src):
        work = src

    # 2) 找到所有加密文件：固件（v1/v2 magic）或配置备份（AES-Salted base64）
    crypto_files = []
    for root, _, files in os.walk(work):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                head = open(p, "rb").read(32)
            except Exception:
                continue
            if head.startswith(MAGIC_V1) or head.startswith(MAGIC_V2):
                crypto_files.append((p, "firmware"))
            elif head.startswith(SALTED_B64_PREFIX):
                crypto_files.append((p, "config"))
    crypto_files.sort()
    print(f"[*] 发现 {len(crypto_files)} 个加密文件（固件/配置）")

    summary = []
    passwords = []
    for cf, kind in crypto_files:
        rel = os.path.relpath(cf, work)
        if kind == "config":
            cfg_dir, note = decrypt_config_backup(cf, out_dir)
            print(f"  - {rel}  [配置备份] {note}")
            summary.append((rel, "config-(" + note + ")", 0, "config", cf))
            if cfg_dir:
                pw = recover_passwords(cfg_dir, out_dir)
                passwords.extend(pw)
                for fr, fk, fv in pw:
                    print(f"      口令 {fr}: [{fk}] {fv}")
            continue
        raw = open(cf, "rb").read()
        scheme, dec = decrypt_file(raw)
        outp = os.path.join(out_dir, "images", rel + ".decrypted")
        os.makedirs(os.path.dirname(outp), exist_ok=True)
        with open(outp, "wb") as f:
            f.write(dec)
        kind2 = "u-boot" if re.search(r"u[-_]?boot", rel, re.I) else "install"
        print(f"  - {rel}  [{scheme}]  {len(dec)} 字节 -> {outp}")
        summary.append((rel, scheme, len(dec), kind2, outp))

        if kind2 == "install":
            notes = process_image(outp, out_dir)
            for n in notes:
                print(f"      · {n}")

    # 3) 元信息
    verfile = None
    for root, _, files in os.walk(work):
        for fn in files:
            if fn.endswith(".version"):
                verfile = os.path.join(root, fn)
    info = {}
    if verfile:
        info["version"] = open(verfile).read().strip()

    # 从解包出的根文件系统读发行信息 / 架构
    rootfs = os.path.join(out_dir, "rootfs")
    rel_file = os.path.join(rootfs, "etc", "openwrt_release")
    arch = ""
    if os.path.isfile(rel_file):
        for line in open(rel_file):
            if line.startswith("DISTRIB_ARCH"):
                arch = line.split("=", 1)[1].strip().strip("'")
    bbp = os.path.join(rootfs, "bin", "busybox")
    if not arch and os.path.isfile(bbp):
        try:
            arch = subprocess_file_cmd(bbp)
        except Exception:
            pass

    # 4) 写 summary
    lines = ["# ReyeeOS 固件/配置解密结果", ""]
    if info.get("version"):
        lines += [f"固件版本: {info['version']}", ""]
    if arch:
        lines += [f"目标架构: {arch}", ""]
    lines += ["## 加密文件", ""]
    for rel, scheme, n, kind, outp in summary:
        lines.append(f"- {rel}  →  {scheme} 解密 {n} 字节  ({kind})")
    if passwords:
        lines += ["", "## 恢复的口令", ""]
        for rel, fk, fv in passwords:
            lines.append(f"- {rel}\t[{fk}]\t{fv}")
    lines += ["", "## 输出目录", "", render_tree(out_dir)]
    with open(os.path.join(out_dir, "summary.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")

    print("\n" + "=" * 60)
    print("总结:")
    if info.get("version"):
        print(f"  固件版本: {info['version']}")
    if arch:
        print(f"  目标架构: {arch}")
    for rel, scheme, n, kind, _ in summary:
        print(f"  {rel}  [{scheme}] {n} 字节 ({kind})")
    if passwords:
        print("  恢复的口令:")
        for rel, fk, fv in passwords:
            print(f"    {rel}  [{fk}]  {fv}")
    print("=" * 60)
    print("完整目录树:")
    print(render_tree(out_dir))


def subprocess_file_cmd(path: str) -> str:
    import subprocess
    try:
        out = subprocess.run(["file", "-b", path], capture_output=True, text=True, timeout=10).stdout.strip()
        m = re.search(r"(?i)(mips(el)?|arm|aarch64|x86_?64?)", out)
        return m.group(0) if m else out[:60]
    except Exception:
        return ""


if __name__ == "__main__":
    main()