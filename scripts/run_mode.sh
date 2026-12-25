#!/bin/bash
# The modes of run.sh that follow the emulation check -- analyze, debug, run, boot.
# Called by firmae/pipeline.py after the emulation is ready; it stays shell because
# debug, run and boot are interactive (private serial console) and run in the
# user's terminal process group, so Ctrl-C reaches them as before. analyze has a
# session of its own; the pipeline sends it SIGTERM.
#
# usage: run_mode.sh <mode> <IID> <ARCH> <BRAND> <IP> <WEB_RESULT> <PING_RESULT> <PSQL_IP>

set -e
set -u

if [ $# -ne 8 ]; then
    echo "usage: $0 <mode> <IID> <ARCH> <BRAND> <IP> <WEB_RESULT> <PING_RESULT> <PSQL_IP>"
    exit 2
fi
OPTION=${1}
IID=${2}
ARCH=${3}
BRAND=${4}
IP=${5}
WEB_RESULT=${6}
PING_RESULT=${7}
PSQL_IP=${8}

if [ -e ./firmae.config ]; then
    source ./firmae.config
else
    echo "Error: Could not find 'firmae.config'!"
    exit 1
fi

WORK_DIR=`get_scratch "${IID}"`

# DHCP / user-network images (makeNetwork.py wrote "true" to isDhcp, the same
# test as check_emulation.sh): the guest is reachable only through the
# loopback ports recorded in ${WORK_DIR}/hostfwd, and "ip" is 127.0.0.1 --
# the HOST. Tools that take that address as their target (check_network,
# analyses_all.sh, debug.py) would probe and attack the host's own services,
# as root. Exit codes as in firmae/errors.py (ExitCode).
EXIT_UNREACHABLE=50
EXIT_ANALYSIS=60
USER_NET=false
if grep -sq true "${WORK_DIR}/isDhcp"; then
    USER_NET=true
fi

# background helpers must not outlive us (SIGTERM from the pipeline, Ctrl-C)
trap 'trap "" INT TERM HUP; kill $(jobs -p) 2>/dev/null || true; wait' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Values are quoted throughout: BRAND and IP may be empty, and an unquoted empty
# argument disappears (check_network then got no IP, analyses_all.sh shifted
# arguments). The results are compared, not executed: `($WEB_RESULT)` with an
# empty value ran an empty subshell, i.e. counted as true.
if [ "${OPTION}" = "analyze" ]; then
    # ================================
    # analyze firmware (check vulnerability)
    # ================================
    # firmae/pipeline.py gives us its image lock as stdin. We and `unshare` below
    # hold it: a new run of this image cannot start before the last tool is gone.
    exec 9<&0 < /dev/null
    LOG_DIR=${WORK_DIR}/analysis_log
    mkdir -p "${LOG_DIR}"
    rm -f "${LOG_DIR}/result" "${LOG_DIR}/result.new" "${LOG_DIR}/steps"     # an earlier run's

    # end_early <exit code> <reason>: the analysis did not run, or not to its end.
    # Recorded like a failed step, so the result is never "true".
    end_early () {
        echo -e "[\033[31m-\033[0m] ${2}" >&2
        echo "emulation ${1}" >> "${LOG_DIR}/steps"
        if grep -q ' 0$' "${LOG_DIR}/steps"; then echo partial; else echo false; fi > "${LOG_DIR}/result.new"
        mv "${LOG_DIR}/result.new" "${LOG_DIR}/result"
    }

    if ${USER_NET}; then
        end_early ${EXIT_ANALYSIS} "Analysis is not supported for DHCP/user-network images:\
 the tools would target 127.0.0.1, i.e. the host's own services (the guest is\
 reachable only through the ports in ${WORK_DIR}/hostfwd)"
        exit ${EXIT_ANALYSIS}
    fi
    if [ "${WEB_RESULT}" = true ]; then
        # Whatever talks to the guest's address here runs as root, and without this
        # emulation that address can be another device: confine_analysis keeps the
        # packets on our TAP, and in a PID namespace nothing can outlive us
        # (setpriv: SIGKILL when we die, however that happens).
        CONTAINED=(setpriv --pdeathsig KILL -- unshare --pid --fork --kill-child --mount-proc --
                   env "FIRMAE_ANALYSIS_RESULT=${LOG_DIR}/result.new")
        EMU_PID=""
        end_analysis () {
            trap '' INT TERM HUP PIPE      # a second signal must not cut this short
            set +e
            stop_analysis "${IID}"         # first the tools, then the emulation,
            kill $(jobs -p) 2>/dev/null
            [ -z "${EMU_PID}" ] || wait_for_exit "${EMU_PID}" 20
            release_analysis "${IID}"      # and only then the rule
        }
        trap end_analysis EXIT

        # await <job> <PID>: wait for our background job; fails as soon as process
        # <PID> is gone. `wait`, unlike a foreground sleep, lets our traps run at once.
        await () {
            while kill -0 "${1}" 2>/dev/null && kill -0 "${2}" 2>/dev/null; do
                sleep 1 &
                wait $! || true
            done
            kill -0 "${2}" 2>/dev/null
        }

        echo "[*] Waiting web service..."
        IP=`cat "${WORK_DIR}/ip"` || IP=""          # refused by confine_analysis
        if ! confine_analysis "${IID}" "${IP}"; then
            end_early ${EXIT_ANALYSIS} "Analysis refused (see above)"
            exit ${EXIT_ANALYSIS}
        fi
        "${WORK_DIR}/run_analyze.sh" 9<&- &
        EMU_PID=$!
        "${CONTAINED[@]}" bash -c 'source ./firmae.config && check_network "$1" false' _ "${IP}" \
            > "${LOG_DIR}/web_check" &
        CHECK_PID=$!
        if ! await "${CHECK_PID}" "${EMU_PID}"; then
            end_early ${EXIT_UNREACHABLE} "The emulation ended before its web service answered; nothing was analyzed"
            exit ${EXIT_UNREACHABLE}
        fi
        if ! wait "${CHECK_PID}"; then
            end_early ${EXIT_ANALYSIS} "The web check could not run (see above); nothing was analyzed"
            exit ${EXIT_ANALYSIS}
        fi
        cat "${LOG_DIR}/web_check"
        read -r _ _ WEB _ < "${LOG_DIR}/web_check" || WEB=""
        QEMU_PID=`qemu_pids "${IID}"`
        DEV=`guest_route_dev "${IP}"`
        if [ "${WEB}" != true ] || [ -z "${QEMU_PID}" ]; then
            end_early ${EXIT_UNREACHABLE} "Web unreachable: the emulation of this run does not answer; nothing was analyzed"
            exit ${EXIT_UNREACHABLE}
        fi
        if [[ "${DEV}" != "`tap_prefix "${IID}"`"* ]]; then
            end_early ${EXIT_ANALYSIS} "${IP} is reached through ${DEV:-no device}, not through this image's TAP; nothing was analyzed"
            exit ${EXIT_ANALYSIS}
        fi

        echo -e "[\033[32m+\033[0m] start pentest!"
        (cd analyses && exec "${CONTAINED[@]}" ./analyses_all.sh "${IID}" "${BRAND}" "${IP}" "${PSQL_IP}") &
        TOOLS_PID=$!
        if ! await "${TOOLS_PID}" "${QEMU_PID}"; then
            stop_analysis "${IID}"
            end_early ${EXIT_UNREACHABLE} "The emulation ended during the analysis; the remaining steps were not run"
        elif ! wait "${TOOLS_PID}" || ! mv "${LOG_DIR}/result.new" "${LOG_DIR}/result"; then
            end_early ${EXIT_ANALYSIS} "The analysis tools stopped with an error (see above)"
            exit ${EXIT_ANALYSIS}
        fi

        sync
        # only this image's QEMU; then let run_analyze.sh tear its network down
        stop_qemu "${IID}"
        wait_for_exit "${EMU_PID}" 30
    else
        end_early ${EXIT_UNREACHABLE} "Web unreachable"     # the pipeline sets the exit code
    fi

elif [ "${OPTION}" = "debug" ]; then
    # ================================
    # run debug mode.
    # ================================
    if ${USER_NET}; then
        # PING_RESULT means "web answered through the forward" for these
        # images; "Network unreachable" would be the wrong reason
        echo -e "[\033[31m-\033[0m] Debug mode is not supported for DHCP/user-network images:" \
                "the recorded address belongs to the host." >&2
        exit ${EXIT_UNREACHABLE}
    fi
    if [ "${PING_RESULT}" = true ]; then
        echo -e "[\033[32m+\033[0m] Run debug!"
        while [ ! -f "./scratch/${IID}/run_debug.sh" ];
        do
            echo "Wait until emulation was finished"
            sleep 30
        done
        IP=`cat "${WORK_DIR}/ip"`
        "./scratch/${IID}/run_debug.sh" &
        EMU_PID=$!
        check_network "${IP}" true

        sleep 10
        debug_rc=0
        ./debug.py "${IID}" || debug_rc=$?

        sync
        stop_qemu "${IID}"
        wait_for_exit "${EMU_PID}" 30
        exit "$debug_rc"
    else
        echo -e "[\033[31m-\033[0m] Network unreachable"
    fi
elif [ "${OPTION}" = "run" ]; then
    # ================================
    # just run mode
    # ================================
    if ${USER_NET}; then
        # only the forwarded loopback ports of this image's QEMU, never the
        # host's own 127.0.0.1:80 (scripts/hostfwd_check.sh)
        (
            if ! source "$(dirname "${BASH_SOURCE[0]}")/hostfwd_check.sh"; then
                echo "[!] scripts/hostfwd_check.sh not found: no web check"
            elif read_hostfwd "${WORK_DIR}/hostfwd"; then
                check_hostfwd "${IID}" "${HOSTFWD_HTTP}" "${HOSTFWD_HTTPS}"
            else
                echo "[!] ${WORK_DIR}/hostfwd is missing or invalid: no web check"
            fi
        ) &
    else
        # IP is empty when the network was not reachable: check_network returns at once
        check_network "${IP}" false &
    fi
    "${WORK_DIR}/run.sh"
elif [ "${OPTION}" = "boot" ]; then
    # ================================
    # boot debug mode
    # ================================
    BOOT_KERNEL_PATH=`get_boot_kernel "${ARCH}" true`
    BOOT_KERNEL=./binaries/`basename "${BOOT_KERNEL_PATH}"`
    echo -e "[\033[32m+\033[0m] Connect with gdb-multiarch -q ${BOOT_KERNEL} -ex='target remote:1234'"
    "${WORK_DIR}/run_boot.sh"
fi
