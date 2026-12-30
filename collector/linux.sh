#!/bin/sh
# Murawatch collector for Linux with systemd (Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, SUSE and others).
#
# What it does: reads entries about sign-ins, sudo and accounts from the system journal, and the access logs of
# Apache or nginx if there are any, and sends them to your Murawatch server.
# What it does not do: it changes no logs, opens no other files, and accepts no orders from the server. It runs
# as its own user without rights, not as root.
#
#   See what would be sent, without installing or sending anything:
#     sudo sh linux.sh preview
#   Install. The Machines page shows this line with your own address and code:
#     sudo sh linux.sh install --server https://... --code ...
#     Add --no-web to leave web server logs alone, or --web /path/to/access.log (repeatable) for ones in unusual places.
#   Remove it again:
#     sudo sh /opt/murawatch/collector.sh uninstall
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C

VERSION=1.0
PROGRAM=/opt/murawatch/collector.sh
CONFIG=/etc/murawatch
STATE=/var/lib/murawatch
UNIT=/etc/systemd/system/murawatch.service
MOST_LINES=2000      # sent in one go
MOST_BYTES=1000000

fail() { echo "$*" >&2; exit 1; }

# ---- which entries are read ----
# Every program that signs people in or changes accounts. The pattern leaves out their routine messages.
WANTED='Failed |Accepted |Invalid user|authenticating user|maximum authentication attempts|COMMAND=|FAILED SU|authentication failure|new user: |delete user |to group|password changed for|REPLACE \('
journal() {
  journalctl --quiet --no-pager --all --output=json --output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_HOSTNAME \
    -t sshd -t sshd-session -t sudo -t su -t useradd -t userdel -t usermod -t gpasswd -t passwd -t chpasswd -t crontab "$@"
}

# Pictures, styles and scripts that were simply delivered say nothing, and are most of the lines.
ORDINARY='"(GET|HEAD) [^ ?.]*\.(css|js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|mp4|webm) HTTP/[0-9.]+" (200|206|304) '

# ---- sending ----
# Sends the file $1 and prints the server's answer code. $2 is a problem to report, or nothing.
send() {
  { printf '{"collector":"%s","problem":"%s"}\n' "$VERSION" "$2"; cat "$1"; } | gzip -c > "$TMP/body.gz"
  code=$(curl --silent --show-error --max-time 60 --max-redirs 0 --proto "$PROTO" --output "$TMP/reply" --write-out '%{http_code}' \
    --header "@$CONFIG/header" --header 'Content-Type: application/octet-stream' --data-binary "@$TMP/body.gz" "$SERVER/api/collector/events" 2> "$TMP/error") || code=000
  echo "$code"
}

# Only https, except to this same machine for a try-out.
check_server() {
  case "$1" in
    https://*) PROTO='=https' ;;
    http://localhost | http://localhost:* | http://127.0.0.1 | http://127.0.0.1:*) PROTO='=http' ;;
    *) fail 'The server address must start with https://' ;;
  esac
}

# ---- running ----
# Puts new journal entries into $TMP/part and the place to go on from into $TMP/cursor.
take_journal() {
  : > "$TMP/part"; : > "$TMP/cursor"
  if [ -s "$STATE/cursor" ]; then
    journal --after-cursor="$(cat "$STATE/cursor")" 2> "$TMP/error" | head -n "$MOST_LINES" > "$TMP/raw"
    # A cursor that the journal no longer knows, after its files were deleted: start again with the last day.
    if [ ! -s "$TMP/raw" ] && grep -qi 'cursor' "$TMP/error"; then rm -f "$STATE/cursor"; fi
  else
    journal --since '-24h' 2> "$TMP/error" | head -n "$MOST_LINES" > "$TMP/raw"
  fi
  [ -s "$TMP/raw" ] || return 0
  tail -n 1 "$TMP/raw" | sed -n 's/.*"__CURSOR" *: *"\([^"]*\)".*/\1/p' > "$TMP/cursor"
  # A message that is not plain text is written as a list of numbers, and is let through so that nobody can hide in one.
  grep -E "$WANTED|\"MESSAGE\" *: *\\[" "$TMP/raw" > "$TMP/part" || :
  [ "$(wc -l < "$TMP/raw")" -lt "$MOST_LINES" ] || MORE=1
}

# Puts new lines of the web log $1 into $TMP/part, and the place to go on from into $TMP/place ("inode offset").
take_web() {
  : > "$TMP/part"; : > "$TMP/place"
  file=$1
  mark="$STATE/web-$(printf '%s' "$1" | cksum | tr -d ' ')"
  inode=$(stat -c %i "$file") || return 0
  size=$(stat -c %s "$file")
  if [ -s "$mark" ]; then
    read -r old at < "$mark"
    if [ "$old" != "$inode" ]; then
      # The log was changed over to a new file. Finish the old one first, if it is still there.
      if [ -r "$1.1" ] && [ "$(stat -c %i "$1.1")" = "$old" ] && [ "$(stat -c %s "$1.1")" -gt "$at" ]; then
        file=$1.1; size=$(stat -c %s "$file"); inode=$old
      else at=0; fi
    elif [ "$size" -lt "$at" ]; then at=0; fi
  else at=$size; fi   # the first time, only what comes from now on
  if [ "$size" -gt "$at" ]; then
    tail -c "+$((at + 1))" "$file" | head -c "$MOST_BYTES" > "$TMP/raw"
    got=$(wc -c < "$TMP/raw")
    # Only whole lines: the last one may still be being written. A line longer than everything we take is skipped.
    if [ "$(tail -c 1 "$TMP/raw" | wc -l)" -eq 0 ] && [ "$(wc -l < "$TMP/raw")" -gt 0 ]; then
      got=$((got - $(tail -n 1 "$TMP/raw" | wc -c)))
      sed '$d' "$TMP/raw" > "$TMP/whole" && mv "$TMP/whole" "$TMP/raw"
    elif [ "$(wc -l < "$TMP/raw")" -eq 0 ] && [ "$got" -lt "$MOST_BYTES" ]; then got=0; : > "$TMP/raw"; fi
    # So many lines may not fit into one delivery. What is left over waits for the next round.
    if [ "$(wc -l < "$TMP/raw")" -gt "$MOST_LINES" ]; then
      head -n "$MOST_LINES" "$TMP/raw" > "$TMP/whole" && mv "$TMP/whole" "$TMP/raw"
      got=$(wc -c < "$TMP/raw")
    fi
    grep -vE "$ORDINARY" "$TMP/raw" > "$TMP/part" || :
    at=$((at + got))
    [ "$got" -eq 0 ] || [ "$size" -le "$at" ] || MORE=1
  fi
  echo "$inode $at" > "$TMP/place"
}

# A single entry that is too large for the server is left out, or nothing would ever follow it.
leave_out_if_too_large() {
  if [ "$code" = 413 ] && [ "$MOST_LINES" -le 1 ]; then echo 'One entry is too large and was left out.' >&2; code=200; fi
}

run() {
  SERVER=$(cat "$CONFIG/server") || fail "Cannot read $CONFIG/server"
  check_server "$SERVER"
  TMP=$(mktemp -d) || fail 'No room for temporary files.'
  trap 'rm -rf "$TMP"' EXIT
  trap 'exit 0' TERM INT
  wait=60
  while :; do
    MORE=0
    problem=''
    # Anybody may ask for the journal, but without the right to see it, the answer is empty.
    [ -n "$(journalctl --quiet --no-pager -n 1 _PID=1 2> /dev/null)" ] || problem='The system journal could not be read.'
    take_journal
    cp "$TMP/cursor" "$TMP/next"
    code=$(send "$TMP/part" "$problem")
    leave_out_if_too_large
    if [ "$code" = 200 ] && [ -s "$TMP/next" ]; then cp "$TMP/next" "$STATE/cursor.new" && mv "$STATE/cursor.new" "$STATE/cursor"; fi

    if [ "$code" = 200 ] && [ -r "$CONFIG/web" ]; then
      while IFS= read -r log; do
        [ -n "$log" ] || continue
        if [ ! -r "$log" ]; then problem="The web log $(printf '%s' "$log" | tr -cd 'A-Za-z0-9/._-') could not be read."; continue; fi
        take_web "$log"
        if [ -s "$TMP/part" ]; then code=$(send "$TMP/part" "$problem"); leave_out_if_too_large; fi
        [ "$code" = 200 ] || break
        [ -s "$TMP/place" ] && cp "$TMP/place" "$mark.new" && mv "$mark.new" "$mark"
      done < "$CONFIG/web"
      # Reported last, so that it stays visible until the next round.
      if [ "$code" = 200 ] && [ -n "$problem" ]; then : > "$TMP/part"; code=$(send "$TMP/part" "$problem"); fi
    fi

    case $code in
      200) if [ "$MORE" = 1 ]; then wait=1; else wait=60; fi
        [ "$MOST_LINES" -ge 2000 ] || MOST_LINES=$((MOST_LINES * 2)) ;;
      401) echo 'The server no longer knows this machine. It was removed on the Machines page.' >&2; wait=3600 ;;
      413) MOST_LINES=$(((MOST_LINES + 1) / 2)); wait=1 ;;   # too much at once: try with fewer entries
      429) echo "The server takes no more for now: $(head -c 300 "$TMP/reply" 2> /dev/null | tr -c "[:print:]" " ")" >&2; wait=900 ;;
      *) echo "Not sent. Answer $code: $(head -c 300 "$TMP/error" "$TMP/reply" 2> /dev/null | tr -c '[:print:]' ' ')" >&2
        [ "$wait" -ge 60 ] || wait=60
        wait=$((wait * 2)); [ "$wait" -le 900 ] || wait=900 ;;
    esac
    sleep "$wait" & wait $! || :
  done
}

# ---- installing ----
need_root() { [ "$(id -u)" = 0 ] || fail 'Run this with sudo.'; }

find_web_logs() { for f in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log; do [ -f "$f" ] && echo "$f"; done; :; }

# The collector gets no rights to logs it may not read. On some systems only root may read those of the web server.
readable_web_logs() {
  find_web_logs | while IFS= read -r f; do
    if runuser -u murawatch -- test -r "$f"; then echo "$f"; else echo "Left out, because only root may read it: $f" >&2; fi
  done
}

install_it() {
  need_root
  server=''; join=''; web=auto; list=''
  while [ $# -gt 0 ]; do
    case $1 in
      --server) server=${2:-}; shift ;;
      --code) join=${2:-}; shift ;;
      --no-web) web=none ;;
      --web) web=some; list="$list${2:-}
"; shift ;;
      *) fail "Unknown option: $1" ;;
    esac
    [ $# -gt 0 ] || fail 'An option is missing its value.'
    shift
  done
  [ -n "$server" ] && [ -n "$join" ] || fail 'Use: sudo sh linux.sh install --server https://... --code ...'
  server=${server%/}
  check_server "$server"
  case $server in *[!A-Za-z0-9:/._-]*) fail 'That is not a valid server address.' ;; esac
  case $join in *[!A-Za-z0-9_-]*) fail 'That is not a valid code.' ;; esac
  for tool in curl gzip journalctl systemctl stat cksum runuser; do command -v "$tool" > /dev/null || fail "This needs the program $tool."; done
  [ ! -e "$CONFIG/header" ] || fail 'It is already installed. To start over, uninstall it first.'
  [ -f "$0" ] || fail 'Save this script to a file first, then run that file.'

  id murawatch > /dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin murawatch || fail 'The user murawatch could not be created.'
  for group in systemd-journal adm; do if getent group "$group" > /dev/null; then usermod -a -G "$group" murawatch; fi; done
  install -d -m 0755 -o root -g root /opt/murawatch
  install -d -m 0750 -o root -g murawatch "$CONFIG"
  install -d -m 0750 -o murawatch -g murawatch "$STATE"
  install -m 0755 -o root -g root "$0" "$PROGRAM"

  name=$(uname -n | cut -d. -f1 | tr -cd 'A-Za-z0-9._-')
  reply=$(printf '{"code":"%s","name":"%s","system":"linux","version":"%s","server":true}' "$join" "${name:-linux}" "$VERSION" |
    curl --silent --show-error --max-time 60 --max-redirs 0 --proto "$PROTO" --header 'Content-Type: application/json' --data-binary @- "$server/api/collector/enroll") || fail 'The server could not be reached.'
  key=$(printf '%s' "$reply" | sed -n 's/.*"key":"\([A-Za-z0-9_-]*\)".*/\1/p')
  if [ -z "$key" ]; then rm -rf "$CONFIG" "$STATE" /opt/murawatch; fail "The server did not accept this machine: $reply"; fi
  printf '%s\n' "$server" > "$CONFIG/server"
  printf 'Authorization: Bearer %s\n' "$key" > "$CONFIG/header"
  case $web in auto) readable_web_logs ;; some) printf '%s' "$list" ;; none) : ;; esac > "$CONFIG/web"
  chown root:murawatch "$CONFIG/server" "$CONFIG/header" "$CONFIG/web"
  chmod 0640 "$CONFIG/server" "$CONFIG/header" "$CONFIG/web"

  cat > "$UNIT" << EOF
[Unit]
Description=Murawatch collector: sends security entries from the logs to $server
After=network-online.target
Wants=network-online.target

[Service]
User=murawatch
Group=murawatch
ExecStart=/bin/sh $PROGRAM run
Restart=always
RestartSec=30
Nice=10
ReadWritePaths=$STATE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
NoNewPrivileges=yes
LockPersonality=yes
CapabilityBoundingSet=
MemoryMax=200M

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$UNIT"
  systemctl daemon-reload
  systemctl enable --now murawatch.service || fail 'The service could not be started. See: systemctl status murawatch'
  echo "Done. ${name:-This machine} now sends its security entries. Web logs: $(tr '\n' ' ' < "$CONFIG/web")"
}

uninstall_it() {
  need_root
  systemctl disable --now murawatch.service 2> /dev/null || :
  if [ -r "$CONFIG/header" ] && [ -r "$CONFIG/server" ]; then
    SERVER=$(cat "$CONFIG/server"); check_server "$SERVER"
    curl --silent --output /dev/null --fail --max-time 30 --proto "$PROTO" --header "@$CONFIG/header" --header 'Content-Type: application/json' --data '{}' "$SERVER/api/collector/leave" ||
      echo 'The server could not be told. Remove this machine on the Machines page.' >&2
  fi
  rm -f "$UNIT"
  systemctl daemon-reload
  rm -rf /etc/murawatch /var/lib/murawatch /opt/murawatch
  if id murawatch > /dev/null 2>&1; then userdel murawatch; fi
  echo 'Removed.'
}

preview() {
  need_root
  echo 'Entries from the last 24 hours that would be sent. Nothing is sent or installed.'
  TMP=$(mktemp -d) || fail 'No room for temporary files.'
  trap 'rm -rf "$TMP"' EXIT
  journal --since '-24h' | grep -E "$WANTED" > "$TMP/raw" || :
  echo "System journal: $(wc -l < "$TMP/raw") entries. The first ones:"
  head -n 3 "$TMP/raw" | cut -c 1-400
  find_web_logs | while IFS= read -r f; do
    echo "$f: $(grep -cvE "$ORDINARY" "$f") lines in the whole file. The last one:"
    grep -vE "$ORDINARY" "$f" | tail -n 1 | cut -c 1-400
  done
}

case ${1:-} in
  install) shift; install_it "$@" ;;
  uninstall) uninstall_it ;;
  preview) preview ;;
  run) run ;;
  *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
