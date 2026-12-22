"""Strict, checkpoint-specific Frontier VII schema-1 handoff. No archive-supplied commands execute."""
import hashlib, json, pathlib, re, shutil, subprocess, tarfile
CFG=json.loads(pathlib.Path(__file__).with_name("checkpoint.json").read_text())
QUAL="expensive-kvm-qualification-x86_64-no-kernel.tar.gz"
QUAL_MUSL="expensive-kvm-qualification-x86_64-musl-no-kernel.tar.gz"
PERF="expensive-perf-qualify-x86_64.tar.gz"
CLI=("expensive-linux-x86_64","expensive-linux-x86_64-musl")
COUNTS={"kvm_integration":12,"adversarial":5,"vertical_slice":6}
NAMES=("sha256_bench","memfd_ingest_bench","snapshot_bench","coding_agent_eval","isolated_warm_clone_bench")
QFILES={*COUNTS,"initramfs.cpio.gz","disk.ext4","expensive"}
def digest(path):
    with pathlib.Path(path).open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def checked(path,sha):
    if not isinstance(sha,str) or not re.fullmatch("[0-9a-f]{64}",sha) or digest(path)!=sha: raise ValueError("digest mismatch: "+str(path))
def fetch(url,out,sha,cap):
    subprocess.run(["curl","--proto","=https","--fail","--location","--max-time","120","--max-filesize",str(cap),url,"--output",str(out)],check=True)
    checked(out,sha)
def fetch_inputs(dest,kind):
    dest.mkdir(parents=True,exist_ok=False)
    base="https://github.com/piperland/expensive-bench/releases/download/"
    names=(QUAL,QUAL_MUSL,PERF,*CLI,CFG["comparison_fixture"]) if kind=="qualification" else (*CLI,PERF)
    for n in names:
        fetch(base+CFG["release_tag"]+"/"+n,dest/n,CFG["assets"][n],134217728)
        if (dest/n).stat().st_size != CFG["asset_bytes"][n]: raise ValueError("release asset size mismatch: "+n)
    for n in CLI: (dest/n).chmod(0o755)
    if kind=="qualification":
        fetch("https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-6.1.155",dest/"vmlinux",CFG["qualification_kernel_sha256"],134217728)
    else:
        fetch(base+CFG["baseline_release"]+"/"+CLI[0],dest/"baseline",CFG["baseline_sha256"],134217728)
        fetch(base+CFG["previous_release"]+"/"+CLI[1],dest/"previous",CFG["previous_sha256"],134217728)
        for n in (*CLI,"baseline","previous"): (dest/n).chmod(0o755)
def elf(path):
    with path.open("rb") as f: v=f.read(20)
    if len(v)!=20 or v[:6]!=b"\x7fELF\x02\x01" or v[18:20]!=b"\x3e\x00": raise ValueError("not an x86-64 ELF")
def verify_linkage(path,target):
    elf(path)
    with path.open("rb") as f: header=f.read(18)
    if header[16:18]!=b"\x03\x00":raise ValueError("not PIE ELF ET_DYN")
    phdr=subprocess.check_output(["readelf","-lW",str(path)],text=True)
    dyn=subprocess.check_output(["readelf","-dW",str(path)],text=True)
    has_interp=bool(re.search(r"^\s*INTERP\s",phdr,re.M))
    has_needed="(NEEDED)" in dyn
    if target=="x86_64-unknown-linux-musl":
        if has_interp or has_needed: raise ValueError("musl binary is not static")
    elif target=="x86_64-unknown-linux-gnu":
        if not has_interp or not has_needed:raise ValueError("GNU binary is not dynamically linked")
    else:raise ValueError("unknown target")
def unpack(archive,dest,kind,verify_archive=True):
    if kind=="qualification":name,expected,target=QUAL,QFILES,"x86_64-unknown-linux-gnu"
    elif kind=="qualification-musl":name,expected,target=QUAL_MUSL,QFILES,"x86_64-unknown-linux-musl"
    elif kind=="performance":name,expected,target=PERF,set(NAMES),"x86_64-unknown-linux-gnu"
    else:raise ValueError("unknown archive kind")
    if verify_archive:
        checked(archive,CFG["assets"][name])
        if archive.stat().st_size != CFG["asset_bytes"][name]: raise ValueError("archive byte count mismatch")
    dest.mkdir()
    seen=set()
    with tarfile.open(archive,"r|gz") as t:
        for m in t:
            cap=131072 if m.name=="manifest.json" else 32*1024**2
            if m.name not in expected|{"manifest.json"} or m.name in seen or not m.isfile() or not 0<m.size<=cap: raise ValueError("invalid archive member "+m.name)
            with t.extractfile(m) as inp,(dest/m.name).open("xb") as out: shutil.copyfileobj(inp,out,1024*1024)
            seen.add(m.name)
    if seen!=expected|{"manifest.json"}: raise ValueError("member set mismatch")
    if verify_archive: checked(dest/"manifest.json",CFG["manifest_sha256"][name])
    m=json.loads((dest/"manifest.json").read_text())
    expected_fields={"schema_version","archive","kind","branch","commit","tree","target","files"}
    if kind.startswith("qualification"):expected_fields.add("omitted_vmlinux_sha256")
    if set(m)!=expected_fields: raise ValueError("unexpected checkpoint manifest fields")
    if type(m.get("schema_version")) is not int or m["schema_version"]!=CFG["manifest_schema_version"] or m.get("commit")!=CFG["engine_commit"] or m.get("tree")!=CFG["source_tree"] or m.get("branch")!=CFG["branch"]: raise ValueError("source provenance mismatch")
    if m.get("archive")!=name or m.get("kind")!=("kvm-qualification-suite-no-kernel" if kind.startswith("qualification") else "perf-qualification-suite"): raise ValueError("archive identity/kind mismatch")
    if not isinstance(m.get("files"),dict) or set(m["files"])!=expected: raise ValueError("manifest file set mismatch")
    for n in expected:
        x=m["files"][n]
        if set(x)!={"sha256","size_bytes"}: raise ValueError("unexpected file metadata")
        if type(x["size_bytes"]) is not int or x["size_bytes"]!=(dest/n).stat().st_size: raise ValueError("size mismatch")
        checked(dest/n,x["sha256"])
        if n in COUNTS or n in NAMES or n=="expensive": elf(dest/n);(dest/n).chmod(0o755)
    if m.get("target")!=target or (kind.startswith("qualification") and m.get("omitted_vmlinux_sha256")!=CFG["qualification_kernel_sha256"]):
        raise ValueError("target or kernel hash mismatch")
    if kind.startswith("qualification"):
        for n,h in CFG["guest_fixture_sha256"].items():checked(dest/n,h)
        cli=CLI[1] if target.endswith("musl") else CLI[0]
        checked(dest/"expensive",CFG["assets"][cli])
        if (dest/"expensive").stat().st_size!=CFG["cli_bytes"][cli]:raise ValueError("embedded CLI size mismatch")
        # The redundant CLI is never executed; ensure byte identity with the separately pinned runtime.
    if verify_archive:
        for n in set((*COUNTS,"expensive") if kind.startswith("qualification") else NAMES):verify_linkage(dest/n,target)
    return m
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("kind",choices=("ab","qualification"));p.add_argument("dest",type=pathlib.Path);a=p.parse_args()
    fetch_inputs(a.dest,a.kind)


