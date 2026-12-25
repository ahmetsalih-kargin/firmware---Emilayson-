# shellcheck shell=bash
# Runs as root, chroot'ed into the firmware: its file names and kernel strings
# are data. No globbing, no unquoted expansion, no `test -v` or arithmetic on
# them. (No here-string or <( ) either: both need the image's /tmp or /dev/fd.)
set -f
LC_ALL=C
BUSYBOX="/busybox"
# the only paths accepted as init candidates
SANE_PATH='^/[A-Za-z0-9_./+,:@%=~#-]+$'

# init candidates, one per line, in the order they are tried
list_candidates() {
  if [ -e /kernelInit ]; then
    "${BUSYBOX}" strings ./kernelInit | "${BUSYBOX}" tr ' \t' '\n\n' |
      "${BUSYBOX}" awk '{split($0,a,"="); print a[2]}'
  fi
  # kernel not handle this program
  if [ -e /init ]; then
    if [ ! -d /init ]; then
      echo /init
    fi
  fi
  # a path with a newline would come out as two
  "${BUSYBOX}" find / \( -name "preinitMT" -o -name "preinit" -o -name "rcS" \) ! -path $'*\n*'
}

"${BUSYBOX}" touch /firmadyne/init

if [ "$FIRMAE_BOOT" = true ]; then
  # the whole list first (the loop changes the image), unique in the original order
  CANDIDATES=$(list_candidates | "${BUSYBOX}" awk '!u[$0]++')
  printf '%s\n' "${CANDIDATES}" | while IFS= read -r FILE
  do
    [[ "${FILE}" =~ ${SANE_PATH} ]] || continue
    if [[ -d "${FILE}" ]]; then
      continue
    fi
    if [[ ! -e "${FILE}" ]]; then # can't found original file (symbolic link or just file)
      if [[ -h "${FILE}" ]]; then # remove old symbolic link
        "${BUSYBOX}" rm "${FILE}"
      fi
      # find original program from binary directories
      FILE_NAME=$("${BUSYBOX}" basename "${FILE}")
      [[ ${#FILE_NAME} -le 255 ]] || continue # too long for a file name
      # match just this name: `.+.+` as operators takes quadratic time on a long line
      # (no grep -F: in a binary, busybox then stops at the first NUL of a line)
      NAME_RE=${FILE_NAME//./[.]}
      NAME_RE=${NAME_RE//+/[+]}
      if ("${BUSYBOX}" find /bin /sbin /usr/sbin /usr/sbin -type f -exec "${BUSYBOX}" grep -qr -e "${NAME_RE}" {} \;); then
        TARGET_FILE=$("${BUSYBOX}" find /bin /sbin /usr/sbin /usr/sbin -type f -exec "${BUSYBOX}" grep -rl -e "${NAME_RE}" {} \; | "${BUSYBOX}" head -1)
        [[ -n "${TARGET_FILE}" ]] || continue
        "${BUSYBOX}" ln -s "${TARGET_FILE}" "${FILE}"
      else
        continue
      fi
    fi
    if [[ -e "${FILE}" ]]; then
      printf '%s\n' "${FILE}" >> /firmadyne/init
    fi
  done
fi

"${BUSYBOX}" echo '/firmadyne/preInit.sh' >> /firmadyne/init

if [ "$FIRMAE_ETC" = true ]; then
    if [ -e /etc/init.d/uhttpd ]; then
        echo -n "/etc/init.d/uhttpd start" > /firmadyne/service
        echo -n "uhttpd" > /firmadyne/service_name
    elif [ -e /usr/bin/httpd ]; then
        echo -n "/usr/bin/httpd" > /firmadyne/service
        echo -n "httpd" > /firmadyne/service_name
    elif [ -e /usr/sbin/httpd ]; then
        echo -n "/usr/sbin/httpd" > /firmadyne/service
        echo -n "httpd" > /firmadyne/service_name
    elif [ -e /bin/goahead ]; then
        echo -n "/bin/goahead" > /firmadyne/service
        echo -n "goahead" > /firmadyne/service_name
    elif [ -e /bin/alphapd ]; then
        echo -n "/bin/alphapd" > /firmadyne/service
        echo -n "alphapd" > /firmadyne/service_name
    elif [ -e /bin/boa ]; then
        echo -n "/bin/boa" > /firmadyne/service
        echo -n "boa" > /firmadyne/service_name
    elif [ -e /usr/sbin/lighttpd ]; then # for Ubiquiti firmwares
        echo -n "/usr/sbin/lighttpd -f /etc/lighttpd/lighttpd.conf" > /firmadyne/service
        echo -n "lighttpd" > /firmadyne/service_name
    fi
fi
