"""Build a synthetic compiler fixture from the runner's distro packages only.
Record exact installed package versions and copied-file digests; do not distribute disk."""
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, tarfile, io
from handoff import digest
def command(*args):
    return subprocess.check_output(args,text=True).strip()
FILES={
"src/calc.h":r'''#include <stdint.h>
int64_t calc_add(int64_t a,int64_t b);
int64_t calc_mul(int64_t a,int64_t b);
int64_t calc_pow(int64_t base,uint32_t exp);
''',
"src/calc.c":r'''#include "calc.h"
int64_t calc_add(int64_t a,int64_t b){return a+b;}
int64_t calc_mul(int64_t a,int64_t b){return a*b;}
int64_t calc_pow(int64_t base,uint32_t exp){(void)exp;return base;}
''',
"src/main.c":r'''#include "calc.h"
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv){
 if(argc!=3)return 2;
 printf("CALC_OUT:%lld\n",(long long)calc_pow(strtoll(argv[1],0,10),(uint32_t)strtoul(argv[2],0,10)));
 return 0;
}
''',
"tests/test_calc.c":r'''#include "../src/calc.h"
#include <stdio.h>
int main(void){
 int n=0;
 if(calc_add(17,25)!=42){puts("FAIL add");n++;}
 if(calc_mul(6,7)!=42){puts("FAIL mul");n++;}
 long long actual=(long long)calc_pow(3,4);
 if(actual!=81){printf("FAIL pow(3,4)=%lld\n",actual);n++;}
 if(n){printf("TESTS_FAIL:%d\n",n);return 1;}
 puts("TESTS_PASS:3/3");return 0;
}
'''
}
def make_repo(out):
    with tarfile.open(out,"w") as t:
        for name,source in sorted(FILES.items()):
            b=source.encode();m=tarfile.TarInfo("calc-repo/"+name);m.size=len(b);m.mode=0o644;m.mtime=0;t.addfile(m,io.BytesIO(b))
PACKAGE_ROOTS=("/usr/bin/","/bin/","/usr/lib/","/lib/","/lib64/","/usr/include/","/usr/libexec/gcc/")
def allowed_package_path(path):
    path=pathlib.PurePosixPath(path)
    return path.is_absolute() and ".." not in path.parts and str(path).startswith(PACKAGE_ROOTS)
def build(stage,record):
    stage.mkdir(parents=True,exist_ok=False)
    for d in ("bin","usr/bin","usr/lib","usr/include","lib","lib64","tmp","workspace","dev","proc","sys","etc"): (stage/d).mkdir(parents=True,exist_ok=True)
    (stage/"tmp").chmod(0o1777)
    packages={}
    def owner(src):
        choices=[str(src),str(src.resolve())]
        for path in choices[:]:
            if path.startswith("/usr/"):choices.append(path[4:])
            elif path.startswith(("/bin/","/lib/","/lib64/")):choices.append("/usr"+path)
        for candidate in dict.fromkeys(choices):
            try:
                row=command("dpkg-query","-S",candidate).splitlines()[0]
                pkg=row.split(": ",1)[0]
                if not re.fullmatch(r"[a-zA-Z0-9.+-]+(?::[a-zA-Z0-9-]+)?",pkg):continue
                packages[pkg]=command("dpkg-query","-W","-f=${Version}",pkg)
                return pkg
            except subprocess.CalledProcessError:pass
        raise ValueError("not owned by an installed distro package: "+str(src))
    copied={}
    def copy(src,dst=None,check=True):
        src=pathlib.Path(src)
        if not src.is_file() or not allowed_package_path(src) or not allowed_package_path(src.resolve()):raise ValueError("invalid package input "+str(src))
        dst=pathlib.Path(dst or str(src).lstrip("/"));out=stage/dst
        if dst.is_absolute() or ".." in dst.parts:raise ValueError("bad destination")
        if out.exists():return
        pkg=owner(src) if check else None
        out.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(src,out,follow_symlinks=True)
        copied[str(dst)]={"sha256":digest(out),"package":pkg}
    def executable(src,dst=None):
        src=pathlib.Path(src);copy(src,dst)
        deps=command("ldd",str(src.resolve()))
        if "not found" in deps:raise ValueError("missing host dependency "+str(src))
        for path in re.findall(r"(?<!\S)(/[^\s]+)",deps):
            copy(path)
    for n in ("sh","cat","ls","rm","mkdir","tar","sync","sed","cp"):
        executable("/bin/"+n,"bin/"+n)
    gcc="/usr/bin/gcc";executable(gcc,"usr/bin/gcc")
    for n in ("as","ld"): executable("/usr/bin/"+n,"usr/bin/"+n)
    for n in ("cc1","collect2","lto-wrapper"):
        executable(command(gcc,"-print-prog-name="+n))
    d=pathlib.Path(command(gcc,"-print-libgcc-file-name")).parent
    for f in sorted(d.glob("*.o"))+sorted(d.glob("libgcc*.a")):copy(f)
    for f in sorted((d/"include").rglob("*")):
        if f.is_file():copy(f)
    arch=command(gcc,"-print-multiarch")
    for n in ("crt1.o","Scrt1.o","crti.o","crtn.o","libc.so","libc.so.6","libc_nonshared.a","libm.so","libm.so.6"):
        f=pathlib.Path("/usr/lib")/arch/n
        if f.is_file():copy(f)
    # GNU linker scripts use absolute /lib paths; copy both aliases for usrmerged hosts.
    for n in ("libc.so.6","libm.so.6","ld-linux-x86-64.so.2"):
        f=pathlib.Path("/lib")/arch/n
        if f.is_file():copy(f)
    copy("/lib64/ld-linux-x86-64.so.2")
    # Select distro C/ABI headers from package manifests, never the entire host include tree.
    for pkg in ("libc6-dev","linux-libc-dev"):
        packages[pkg]=command("dpkg-query","-W","-f=${Version}",pkg)
        for n in command("dpkg-query","-L",pkg).splitlines():
            f=pathlib.Path(n)
            if n.startswith("/usr/include/") and f.is_file():copy(f,check=False)
            if str(f.relative_to("/")) in copied:copied[str(f.relative_to("/"))]["package"]=pkg
    make_repo(stage/"repo.tar")
    record.write_text(json.dumps({"os_release":pathlib.Path("/etc/os-release").read_text(),"packages":packages,"files":copied,"repo_sha256":digest(stage/"repo.tar"),"reproducibility":"exact host package versions and copied-file hashes recorded; raw ext4 image not claimed reproducible"},indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--stage",type=pathlib.Path,required=True);p.add_argument("--record",type=pathlib.Path,required=True);a=p.parse_args();build(a.stage.resolve(),a.record.resolve())
