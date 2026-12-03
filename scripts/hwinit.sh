#!/firmadyne/sh
# FirmAE libhwmock init wrapper (/firmadyne/hwinit.sh, installed by
# firmae/image.py only with FIRMAE_HWMOCK=1). The kernel starts it as PID 1
# through init=/firmadyne/hwinit.sh (scripts/makeNetwork.py, decision table at
# HWMOCK_ENV). It
#   * appends /firmadyne/libhwmock.so to LD_PRELOAD (the FirmAE kernel gives
#     PID 1 LD_PRELOAD=/firmadyne/libnvram*.so; that stays first); every
#     process of the guest inherits it (the library also puts itself back
#     into LD_PRELOAD across execve). Whether the library mocks anything is
#     decided by the table /firmadyne/hwmock.conf alone, so the wrapper
#     exports no switch: FIRMAE_HWINIT (the loop guard below) is the only
#     variable it adds to the guest's environment;
#   * execs the init the kernel would have run without the wrapper, with the
#     same arguments and argv[0] = its path: the path in
#     /firmadyne/hwinit.target, or, when that is empty, missing or unusable,
#     the kernel's default order /sbin/init, /etc/init, /bin/init, /bin/sh.
#
# A failed exec ends a non-interactive shell, and the wrapper is PID 1: the
# guest would panic. The kernel instead tries the next candidate of its
# default order (and, on 2.6, after a failed init=). So before exec each
# candidate is checked for what makes the kernel's exec fail in practice:
#   * not a regular executable file;
#   * "#!" script whose interpreter is not a regular executable file;
#   * ELF whose class, byte order or machine differ from /firmadyne/busybox
#     (FirmAE's binary for this guest), e.g. a binary for another board;
#   * neither ELF nor "#!" (the kernel gives ENOEXEC; a shell would run it
#     as a script instead).
# Such a candidate is skipped, as the kernel's fallback would skip it.
# The header is read with `/firmadyne/busybox od`; without that applet only
# the first check is made. Still NOT caught (the guest panics where the
# kernel would try the next candidate): a dynamic ELF whose loader or
# libraries are missing, a corrupt ELF, a "#!" interpreter that fails
# itself. Difference to a 4.x kernel: for init=<X> it panics when X cannot be
# run; the wrapper falls back to the default order instead (as 2.6 did).
#
# Plain POSIX/busybox sh only. It never starts itself again: a second start
# (a target that leads back here) stops with an error instead of looping.

set -f      # no pathname expansion of words taken from files

if [ -n "${FIRMAE_HWINIT-}" ]; then
    echo "firmae-hwinit: started again (target leads back to the wrapper); giving up" >&2
    exit 127
fi
FIRMAE_HWINIT=1
export FIRMAE_HWINIT

hwinit_lib=/firmadyne/libhwmock.so
if [ -f "${hwinit_lib}" ]; then
    case " ${LD_PRELOAD-} " in
        *" ${hwinit_lib} "*) ;;
        "  ") LD_PRELOAD=${hwinit_lib} ;;
        *) LD_PRELOAD="${LD_PRELOAD} ${hwinit_lib}" ;;
    esac
    export LD_PRELOAD
else
    echo "firmae-hwinit: ${hwinit_lib} is missing; not preloaded" >&2
fi

# hwinit_kind <hex bytes of the first 20 bytes>: "script", "elf <class>
# <data> <machine>" or "other"
hwinit_kind () {
    if [ "$1$2" = 2321 ]; then
        echo script
    elif [ $# -ge 20 ] && [ "$1$2$3$4" = 7f454c46 ]; then
        echo "elf $5 $6 ${19}${20}"
    else
        echo other
    fi
}

hwinit_header () {
    /firmadyne/busybox od -An -tx1 -N20 "$1" 2>/dev/null
}

hwinit_first () {
    echo "${1-}"
}

hwinit_ref=
if [ -f /firmadyne/busybox ] && [ -x /firmadyne/busybox ]; then
    hwinit_ref=$(hwinit_header /firmadyne/busybox) || hwinit_ref=
    if [ -n "${hwinit_ref}" ]; then
        hwinit_ref=$(hwinit_kind ${hwinit_ref})
    fi
    case "${hwinit_ref}" in
        elf*) ;;
        *) hwinit_ref= ;;
    esac
fi

# hwinit_usable <path>: 0 if the kernel could exec it (see above)
hwinit_usable () {
    [ -f "$1" ] && [ -x "$1" ] || return 1
    [ -n "${hwinit_ref}" ] || return 0          # no reference: try it
    hwinit_hex=$(hwinit_header "$1") || return 0
    hwinit_k=$(hwinit_kind ${hwinit_hex})
    case "${hwinit_k}" in
        script)
            hwinit_line=
            IFS= read -r hwinit_line < "$1" || :
            hwinit_line=${hwinit_line#??}
            hwinit_interp=$(hwinit_first ${hwinit_line})
            [ -n "${hwinit_interp}" ] && [ -f "${hwinit_interp}" ] && [ -x "${hwinit_interp}" ]
            return ;;
        "${hwinit_ref}") return 0 ;;
        *) return 1 ;;
    esac
}

hwinit_target=
if [ -f /firmadyne/hwinit.target ]; then
    # read fails at a missing final newline but still sets the variable
    read -r hwinit_target < /firmadyne/hwinit.target || :
fi
case "${hwinit_target}" in
    /firmadyne/hwinit.sh) hwinit_target= ;;
    /*) ;;
    *) hwinit_target= ;;
esac

if [ -n "${hwinit_target}" ]; then
    if hwinit_usable "${hwinit_target}"; then
        echo "firmae-hwinit: exec ${hwinit_target}"
        exec "${hwinit_target}" "$@"
    fi
    echo "firmae-hwinit: ${hwinit_target} cannot be run; trying the kernel default order" >&2
fi

for hwinit_try in /sbin/init /etc/init /bin/init /bin/sh; do
    if hwinit_usable "${hwinit_try}"; then
        echo "firmae-hwinit: exec ${hwinit_try}"
        exec "${hwinit_try}" "$@"
    fi
    if [ -e "${hwinit_try}" ]; then
        echo "firmae-hwinit: ${hwinit_try} cannot be run; skipped" >&2
    fi
done
echo "firmae-hwinit: no working init found" >&2
exit 127
