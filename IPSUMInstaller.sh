#!/bin/bash
# Главное меню: только при интерактивном запуске без аргументов.
if [[ $# == 0 && -t 0 ]]; then
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'IPSUMInstaller' 'Защита от адресов из списка IPSUM' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
    else
        printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'IPSUMInstaller' 'Защита от адресов из списка IPSUM' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
    fi
    printf '%s\n' '  1. Установить / обновить' '  2. Удалить' '  0. Выход'
    read -r -p 'Выберите действие [0–2]: ' _ui_action || exit 1
    case "$_ui_action" in 1) ;; 2) set -- --uninstall ;; 0) exit 0 ;; *) printf '[ERROR] Неверный выбор.\n' >&2; exit 2 ;; esac
    unset _ui_action
fi
# IPSUM Protection. Самодостаточный установщик и обновлятор на Bash.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Запустите от имени root.' >&2; exit 1; fi
umask 077
work=$(mktemp -d) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$work/core.sh" <<'IPSUM_CORE_BASH'
#!/bin/bash
# IPSUM Protection: независимые ipset, UFW/iptables и безопасное обновление списка.
set -Eeuo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077
S=/usr/local/bin/update-blocklist.sh
CONF_DIR=/etc/ipsum
CONF=$CONF_DIR/ipsum.conf
STATE_DIR=/var/lib/ipsum
SNAP=$STATE_DIR/current.list
ATTEMPT=$STATE_DIR/last-attempt
UNIT_DIR=/etc/systemd/system
SET4=ipsum_v4
CHAIN=IPSUM-BLOCK
MAX4=524288
LOG=/var/log/blocklist_update.log
BASE=https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels
B_CYAN='\033[1;36m'; B_GREEN='\033[1;32m'; B_YELLOW='\033[1;33m'; B_RED='\033[1;31m'; NC='\033[0m'
if [[ ! -t 1 || ${TERM:-dumb} == dumb || -n ${NO_COLOR+x} ]]; then
    B_CYAN=''; B_GREEN=''; B_YELLOW=''; B_RED=''; NC=''
fi
WORK=''; BACKUP=''; INSTALLING=0; ROLLBACK=0; CRON_CHANGED=0; RULES_CHANGED=0; SETS_CHANGED=0; UNITS_CHANGED=0
TMPSETS=(); SWAPS=(); SAVED_FILES=(); CHANGED_FILES=(); CREATED_SETS=(); UNINSTALL_DESTROYED=()
log(){
    local level=$1 message=$2 color='' reset=''
    case "${cmd:-}" in
        install|--install|--uninstall)
            case "$level" in SUCCESS) level=OK;; WARNING) level=WARN;; esac
            if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
                case "$level" in INFO) color='\033[1;36m';; OK) color='\033[1;32m';; WARN) color='\033[1;33m';; ERROR) color='\033[1;31m';; esac
                [[ -z $color ]] || reset='\033[0m'
            fi
            printf '%b[%s]%b %s\n' "$color" "$level" "$reset" "$message";;
        *) printf '%s [%s] %s\n' "$(date '+%F %T')" "$level" "$message";;
    esac
}
info(){ printf '%b\n' "${B_CYAN}[INFO]${NC} $*"; }
ok(){ printf '%b\n' "${B_GREEN}[OK]${NC} $*"; }
warn(){ printf '%b\n' "${B_YELLOW}[WARN]${NC} $*" >&2; }
die(){ printf '%b\n' "${B_RED}[ERROR]${NC} $*" >&2; exit 1; }
ask(){ local a; read -r -p "$1 [y/N]: " a || return 1; [[ $a =~ ^[Yy]$ ]]; }
# Проверяем владельца и права; конфигурацию никогда не исполняем как Bash.
trusted_dir(){ local p=$1 a; [[ -d $p && ! -L $p ]] || return 1; a=$(stat -c '%u %a' -- "$p") || return 1; [[ ${a%% *} == 0 ]] && (( (8#${a##* } & 0022)==0 )); }
safe_file(){ local p=$1 a; [[ ! -L $p ]] || return 1; [[ -e $p ]] || return 0; [[ -f $p ]] || return 1; a=$(stat -c '%u %a %h' -- "$p") || return 1; [[ ${a%% *} == 0 && ${a##* } == 1 ]] || return 1; a=${a#* }; (( (8#${a%% *} & 0022)==0 )); }
private_dir(){ [[ ! -L $1 ]] || return 1; [[ -d $1 ]] || mkdir -m 700 -- "$1" || return 1; trusted_dir "$1" && chmod 700 -- "$1"; }
atomic(){ local from=$1 to=$2 mode=${3:-600} tmp; trusted_dir "$(dirname -- "$to")" && safe_file "$to" || return 1; tmp=$(mktemp "${to}.tmp.XXXXXXXX") || return 1; if ! install -m "$mode" -- "$from" "$tmp" || ! mv -fT -- "$tmp" "$to"; then rm -f -- "$tmp"; return 1; fi; }
atomic_preserve(){ local mode; mode=$(stat -c %a -- "$2") || return 1; atomic "$1" "$2" "$mode"; }
backup_file(){ local f=$1 n=${1//\//_}; safe_file "$f" || return 1; SAVED_FILES+=("$f"); if [[ -e $f ]]; then cp -a -- "$f" "$BACKUP/$n" || return 1; fi; }
write_install(){ atomic "$@" || return 1; CHANGED_FILES+=("$2"); }
write_preserve(){ local mode; mode=$(stat -c %a -- "$2") || return 1; write_install "$1" "$2" "$mode"; }
rollback_files(){ local f n; for f in "${CHANGED_FILES[@]}"; do n=${f//\//_}; if [[ -f $BACKUP/$n ]]; then atomic "$BACKUP/$n" "$f" "$(stat -c %a "$BACKUP/$n")" || warn "Не восстановлен $f"; else rm -f -- "$f" || warn "Не удалён $f"; fi; done; }
min_for(){ local -a mins=(0 1000 500 100 50 20 10 5 1); printf '%s\n' "${mins[$1]}"; }
valid_url(){ [[ $1 =~ ^https://[^[:space:][:cntrl:]]+$ && $1 != *'\\'* ]]; }
# Старые значения printf %q содержат обратные косые черты. Разрешаем только простые строки,
# одинарные/двойные кавычки и экранированные символы, без вычисления выражений.
read_config(){ local f=$1 line key val out ch i; MODE=iptables; LEVEL=3; MIN_ENTRIES=''; LIST_URL=''; local -A seen=(); safe_file "$f" || return 1; [[ -f $f ]] || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^(MODE|LEVEL|MIN_ENTRIES|LIST_URL)=(.*)$ ]] || return 1
        key=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}; [[ -z ${seen[$key]+x} ]] || return 1; seen[$key]=1
        if [[ $val == \'*\' || $val == \"*\" ]]; then val=${val:1:${#val}-2}; else
            # Старый %q: обратная косая черта экранирует ровно один символ.
            out=''; for ((i=0;i<${#val};i++)); do ch=${val:i:1}; if [[ $ch == \\ ]]; then i=$((i+1)); ((i<${#val})) || return 1; ch=${val:i:1}; fi; out+=$ch; done; val=$out
        fi
        case $key in MODE) MODE=$val;; LEVEL) LEVEL=$val;; MIN_ENTRIES) MIN_ENTRIES=$val;; LIST_URL) LIST_URL=$val;; esac
    done < "$f"
    [[ $MODE == iptables || $MODE == ufw ]] && [[ $LEVEL =~ ^[1-8]$ ]] || return 1
    if [[ -n $MIN_ENTRIES ]]; then [[ $MIN_ENTRIES =~ ^[1-9][0-9]{0,5}$ ]] && ((MIN_ENTRIES<=MAX4)) || return 1; fi
    [[ -z $LIST_URL ]] || valid_url "$LIST_URL" || return 1
    MIN_ENTRIES=${MIN_ENTRIES:-$(min_for "$LEVEL")}; URL=${LIST_URL:-$BASE/$LEVEL.txt}
}
# IPv4 и CIDR: канонический адрес, проверка всего диапазона, а не только первого октета.
normalize(){ local src=$1 dest=$2 public=$3 minprefix=$4
    awk -v public="$public" -v minp="$minprefix" '
    function num(a,b,c,d){return ((a*256+b)*256+c)*256+d}
    function add(a,b,c,d,p, i){i=++N; lo[i]=num(a,b,c,d); hi[i]=lo[i]+2^(32-p)-1}
    BEGIN{add(0,0,0,0,8);add(10,0,0,0,8);add(100,64,0,0,10);add(127,0,0,0,8);add(169,254,0,0,16);add(172,16,0,0,12);add(192,0,0,0,24);add(192,0,2,0,24);add(192,88,99,0,24);add(192,168,0,0,16);add(198,18,0,0,15);add(198,51,100,0,24);add(203,0,113,0,24);add(224,0,0,0,4);add(240,0,0,0,4)}
    function bad(){printf "Некорректная запись IPv4/CIDR в строке %d\n",NR > "/dev/stderr"; failed=1; exit 1}
    {sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); if($0==""||$0~/^#/)next;
     if(NF!=1)bad(); n=split($1,b,"/"); if(n>2||n<1)bad(); p=32; if(n==2){if(b[2]!~/^[0-9]+$/||length(b[2])>2)bad();p=b[2]+0}; if(p<minp||p>32)bad();
     if(split(b[1],a,".")!=4)bad(); for(i=1;i<=4;i++)if(a[i]!~/^[0-9]+$/||length(a[i])>3||a[i]+0>255||(length(a[i])>1&&a[i]~/^0/))bad();
     x=num(a[1],a[2],a[3],a[4]); size=2^(32-p); if(x%size!=0)bad();
     if(public)for(i=1;i<=N;i++)if(x<=hi[i]&&x+size-1>=lo[i])bad();
     printf "%d.%d.%d.%d/%d\n",a[1],a[2],a[3],a[4],p;
    } END{if(failed)exit 1}' "$src" | sort -u > "$dest"
}
count(){ wc -l < "$1" | tr -d '[:space:]'; }
# Снимок хранит уровень, источник, время, контрольную сумму и точный список в одном файле.
read_snapshot(){ local f=$1 out=$2 header l u ts hash extra actual; safe_file "$f" && [[ -s $f ]] || return 1
    IFS=$'\t' read -r header l u ts hash extra < "$f" || return 1
    [[ $header == IPSUMv2 && $l =~ ^[1-8]$ && $ts =~ ^(0|[1-9][0-9]{0,11})$ && $hash =~ ^[a-f0-9]{64}$ && -z $extra ]] && valid_url "$u" || return 1
    tail -n +2 "$f" > "$out.raw" || return 1
    actual=$(sha256sum "$out.raw") || return 1; [[ ${actual%% *} == "$hash" ]] || return 1
    normalize "$out.raw" "$out" 1 16 && cmp -s "$out.raw" "$out" || return 1
    local n; n=$(count "$out") || return 1; ((n>0 && n<=MAX4)) || return 1
    SNAP_LEVEL=$l; SNAP_URL=$u; SNAP_TIME=$ts
}
make_snapshot(){ local list=$1 dest=$2 ts=$3 h; h=$(sha256sum "$list") || return 1; { printf 'IPSUMv2\t%s\t%s\t%s\t%s\n' "$LEVEL" "$URL" "$ts" "${h%% *}"; cat "$list"; } > "$dest"; }
# Проверяем только собственные наборы. Содержимое ipset save никогда не исполняем вслепую.
read_set(){ local name=$1 dest=$2 mode=$3 data; data=$WORK/save.$name; ipset save "$name" > "$data" || return 1
    awk -v n="$name" '$1=="create"&&$2==n&&$3=="hash:net"{ok=0;for(i=4;i<NF;i++)if($i=="family"&&$(i+1)=="inet")ok=1; if(!ok||seen++)exit 1;next} $1=="add"&&$2==n&&NF==3{print $3;next} {exit 1} END{if(seen!=1)exit 1}' "$data" > "$dest.in" || return 1
    normalize "$dest.in" "$dest" "$mode" "$([[ $mode == 1 ]] && echo 16 || echo 1)"
}
set_exists(){ ipset list -n > "$WORK/names" || return 2; grep -Fxq "$1" "$WORK/names"; }
create_set(){ local n=$1 max=$2; ipset create "$n" hash:net family inet hashsize 4096 maxelem "$max"; }
cleanup_temps(){ local t; for t in "${TMPSETS[@]}"; do ipset destroy "$t" >/dev/null 2>&1 || warn "Не удалён временный набор $t"; done; TMPSETS=(); }
undo_swaps(){ local i pair t n failed=0; for ((i=${#SWAPS[@]}-1;i>=0;i--)); do pair=${SWAPS[i]}; t=${pair%%:*}; n=${pair#*:}; ipset swap "$t" "$n" || { warn "Не удалось вернуть $n; прежнее содержимое осталось в $t"; failed=1; }; done; SWAPS=(); if ((failed)); then TMPSETS=(); return 1; fi; cleanup_temps; }
prepare_swap(){ local name=$1 list=$2 max=$3 public=$4 t rc
    if set_exists "$name"; then read_set "$name" "$WORK/live.$name" "$public" || return 1; cmp -s "$WORK/live.$name" "$list" && return 0
    else rc=$?; ((rc==1)) || return 1; create_set "$name" "$max" || return 1; CREATED_SETS+=("$name"); fi
    t="ips_${BASHPID}_${RANDOM}_${#TMPSETS[@]}"; create_set "$t" "$max" || return 1; TMPSETS+=("$t")
    if [[ -s $list ]]; then awk -v t="$t" '{print "add " t " " $0}' "$list" > "$WORK/batch.$t" && ipset restore < "$WORK/batch.$t" || return 1; fi
    read_set "$t" "$WORK/test.$t" "$public" && cmp -s "$list" "$WORK/test.$t" || return 1
    ipset swap "$t" "$name" || return 1; SWAPS+=("$t:$name")
    read_set "$name" "$WORK/check.$name" "$public" && cmp -s "$list" "$WORK/check.$name"
}
replace_lists(){ local list=$1; SWAPS=(); TMPSETS=(); if ! prepare_swap "$SET4" "$list" "$MAX4" 1; then undo_swaps || :; return 1; fi; }
commit_lists(){ SWAPS=(); cleanup_temps; }
# Старый снимок принимаем только после строгой проверки формата и уровня.
legacy_list(){ local dest=$1 f=$STATE_DIR/ipsets.save l; safe_file "$f" && safe_file "$STATE_DIR/level" && [[ -s $f && -f $STATE_DIR/level ]] || return 1
    l=$(cat "$STATE_DIR/level") || return 1; [[ $l == "$LEVEL" ]] || return 1
    awk -v n="$SET4" '$1=="create"&&$2==n&&$3=="hash:net"{next} $1=="add"&&$2==n&&NF==3{print $3;next} {exit 1}' "$f" > "$dest.in" && normalize "$dest.in" "$dest" 1 16 && [[ -s $dest ]]
}
# Ограничение относится к конкретной паре уровня и источника, не мешает осознанной смене уровня.
fetch_list(){ local old=$1 dest=$2 now last key attempt n previous=0 retry=0; now=$(date +%s) || return 1; key=$(printf '%s\n%s\n' "$LEVEL" "$URL" | sha256sum) || return 1; key=${key%% *}
    if [[ -s $old ]]; then previous=$(count "$old") || return 1; fi
    attempt="$ATTEMPT.$key"; safe_file "$attempt" || return 1
    if [[ -f $attempt ]]; then read -r last < "$attempt" || return 1; [[ $last =~ ^(0|[1-9][0-9]{0,11})$ ]] || return 1; if ((now-last<3600)); then retry=1; fi; fi
    if ((retry)); then
        log INFO 'Загрузка пропущена: минимальный интервал 3600 секунд.'
        [[ -s $old && ${SNAP_LEVEL:-} == "$LEVEL" && ${SNAP_URL:-} == "$URL" ]] || return 1
        cp "$SNAP" "$dest" && cp "$old" "$WORK/new.list"; return
    fi
    printf '%s\n' "$now" > "$WORK/attempt" && atomic "$WORK/attempt" "$attempt" || return 1
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 33554432 --retry 0 -o "$WORK/download" "$URL" || return 1
    [[ -s $WORK/download ]] && [[ $(stat -c %s "$WORK/download") -le 33554432 ]] || return 1
    # Отсутствие завершающего перевода строки допустимо для пользовательской копии.
    normalize "$WORK/download" "$WORK/new.list" 1 16 || return 1
    n=$(count "$WORK/new.list") || return 1; ((n>=MIN_ENTRIES && n<=MAX4)) || { log ERROR "Недопустимый размер списка: $n (минимум $MIN_ENTRIES)."; return 1; }
    if [[ ${SNAP_LEVEL:-} == "$LEVEL" && ${SNAP_URL:-} == "$URL" ]] && ((previous>0 && n*2<previous)); then log ERROR "Список сократился более чем вдвое ($previous → $n)."; return 1; fi
    make_snapshot "$WORK/new.list" "$dest" "$now"
}
# Собственная цепочка используется только в одной из таблиц. Точные прежние правила
# ipsum_v4 распознаются отдельно; ссылки на bad_ips не считаются собственностью IPSUM.
owned_rules(){ local table=$1 src=$2 dest=$3
    awk -v c="$CHAIN" -v t="$table" -v s="$SET4" '
    function hook(h){return (t=="raw"&&(h=="PREROUTING"||h=="OUTPUT"))||(t=="filter"&&(h=="ufw-before-input"||h=="ufw-before-output"||h=="ufw-before-forward"))}
    $1=="-N"&&$2==c{if(exists++)exit 1;print;next}
    $1=="-A"{p[$2]++;h=$2;if(h==c){if($0!="-A "c" -m set --match-set "s" src -j DROP"&&$0!="-A "c" -m set --match-set "s" dst -j DROP")exit 1;print;next}
      if(hook(h)&&($0=="-A "h" -j "c||((h=="PREROUTING"||h=="ufw-before-input")&&$0=="-A "h" -m set --match-set "s" src -j DROP"))){print "-I "h" "p[h]" "substr($0,length("-A "h" ")+1);next}
      for(i=3;i<=NF;i++)if($i==c||$i==s){print "Неизвестная ссылка на IPSUM: "$0 > "/dev/stderr";exit 1}}
    ' "$src" > "$dest" || return 1
    # Порядок в -S может отличаться: сначала декларация, затем цепочка, затем переходы.
    { grep '^-N ' "$dest" || :; grep '^-A ' "$dest" || :; grep '^-I ' "$dest" | sort -k2,2 -k3,3n || :; } > "$dest.sorted"; mv "$dest.sorted" "$dest"
}
get_rules(){ local table=$1 out=$2; iptables -w 10 -t "$table" -S > "$out.all" && owned_rules "$table" "$out.all" "$out"; }
make_rules(){ local table=$1 dest=$2 hook
    local -a hooks=(OUTPUT PREROUTING); [[ $table != filter ]] || hooks=(ufw-before-forward ufw-before-input ufw-before-output)
    : > "$dest"; if [[ $MODE == iptables && $table == raw || $MODE == ufw && $table == filter ]]; then
        { printf '%s\n' "-N $CHAIN" "-A $CHAIN -m set --match-set $SET4 src -j DROP" "-A $CHAIN -m set --match-set $SET4 dst -j DROP"; for hook in "${hooks[@]}"; do printf '%s\n' "-I $hook 1 -j $CHAIN"; done; } > "$dest"; fi
}
# --noflush сохраняет посторонние цепочки. Меняем только проверенные правила.
apply_rules(){ local table=$1 wanted=$2 current=$WORK/current.$1 line hook pos rest tx=$WORK/tx.$1 exists=0 want=0
    get_rules "$table" "$current" || return 1; cmp -s "$current" "$wanted" && return 0
    if grep -q "^-N $CHAIN$" "$current"; then exists=1; fi
    if grep -q "^-N $CHAIN$" "$wanted"; then want=1; fi
    {
        printf '*%s\n' "$table"
        if ((want && !exists)); then printf ':%s - [0:0]\n' "$CHAIN"; fi
        while IFS= read -r line; do if [[ $line == '-I '* ]]; then read -r _ hook pos rest <<< "$line"; printf '%s\n' "-D $hook $rest"; fi; done < "$current"
        if ((exists)); then printf '%s\n' "-F $CHAIN"; if ((!want)); then printf '%s\n' "-X $CHAIN"; fi; fi
        while IFS= read -r line; do [[ $line != '-A '* && $line != '-I '* ]] || printf '%s\n' "$line"; done < "$wanted"
        printf 'COMMIT\n'
    } > "$tx" || return 1
    iptables-restore -w 10 --noflush --test < "$tx" && iptables-restore -w 10 --noflush < "$tx" || return 1
    get_rules "$table" "$current" && cmp -s "$current" "$wanted"
}
ufw_active(){ command -v ufw >/dev/null && ufw status | grep -q '^Status: active$'; }
ensure_rules(){ local t first second
    if [[ $MODE == ufw ]]; then ufw_active && iptables -w 10 -t filter -C INPUT -j ufw-before-input && iptables -w 10 -t filter -C OUTPUT -j ufw-before-output && iptables -w 10 -t filter -C FORWARD -j ufw-before-forward || { log ERROR 'UFW не активен или его цепочки отсутствуют.'; return 1; }; first=filter; second=raw; else first=raw; second=filter; fi
    for t in raw filter; do get_rules "$t" "$WORK/prev.$t" && make_rules "$t" "$WORK/want.$t" || return 1; done
    if ! apply_rules "$first" "$WORK/want.$first" || ! apply_rules "$second" "$WORK/want.$second"; then
        for t in "$first" "$second"; do apply_rules "$t" "$WORK/prev.$t" || warn "Не удалось откатить правила $t"; done; return 1
    fi
}
# Формируем before.rules в секции filter, не удаляя COMMIT и чужие правила.
edit_ufw(){ local src=$1 dest=$2 mode=$3
    awk -v mode="$mode" -v c="$CHAIN" -v s="$SET4" '
    function bad(){print "Неоднозначная конфигурация UFW, строка " NR > "/dev/stderr";err=1;exit 1}
    function block(){if(mode=="ufw"&&!inserted++){print "# --- IPSUM-IPSet: begin ---";print "-A ufw-before-input -j "c;print "-A ufw-before-output -j "c;print "-A ufw-before-forward -j "c;print "-A "c" -m set --match-set "s" src -j DROP";print "-A "c" -m set --match-set "s" dst -j DROP";print "# --- IPSUM-IPSet: end ---"}}
    /^# IPSUM-Blocklist$/ {if(infilter){legacy=$0;next} print;next}
    {if(legacy!=""){if($0=="-A ufw-before-input -m set --match-set bad_ips src -j DROP"){legacy="";next} print legacy;legacy=""}}
    /^\*filter[ \t]*$/{if(infilter||sections++)bad();infilter=1;print;next}
    /^\*/{if(infilter)bad();print;next}
    /^# --- IPSUM-IPSet: begin ---$/{if(!infilter||marked)bad();marked=1;next}
    /^# --- IPSUM-IPSet: end ---$/{if(!marked)bad();marked=0;next}
    {own=($0=="-A ufw-before-input -m set --match-set "s" src -j DROP"||$0=="-A ufw-before-input -j "c||$0=="-A ufw-before-output -j "c||$0=="-A ufw-before-forward -j "c||$0=="-A "c" -m set --match-set "s" src -j DROP"||$0=="-A "c" -m set --match-set "s" dst -j DROP");
    if(marked){if(!own&&$0!~/^[ \t]*$/)bad();next}
    if(infilter&&$0~/^:ufw-before-input[ \t]/)hasinput=1;
    if(infilter&&$0~/^:ufw-before-output[ \t]/)hasoutput=1;
    if(infilter&&$0~/^:ufw-before-forward[ \t]/)hasforward=1;
    if(infilter&&$1==":"c){if($2!="-"||NF!=3)bad();next}
    if(infilter&&own)next;
    if($0~/^-A /)for(i=3;i<=NF;i++)if($i==c||$i==s)bad();
    if(infilter&&($0~/^-A /||$0~/^COMMIT[ \t]*$/)&&!started){started=1;if(mode=="ufw"){if(!hasinput||!hasoutput||!hasforward)bad();print ":"c" - [0:0]";block()}}
    if(infilter&&$0~/^COMMIT[ \t]*$/){infilter=0;closed++} print}
    END{if(legacy!="")print legacy; if(err||marked||infilter||(mode=="ufw"&&(sections!=1||closed!=1||!hasinput||!hasoutput||!hasforward||!inserted)))exit 1}' "$src" > "$dest"
}
# Из сохранённого IPv4 файрвола удаляем исключительно точные правила IPSUM.
# Ничего не сохраняем глобально, а неоднозначные ссылки оставляем для ручной проверки.
edit_persistent(){ local src=$1 dest=$2
    awk -v c="$CHAIN" -v s="$SET4" '
    /^\*/{t=substr($0,2)}
    {if((t=="raw"||t=="filter")&&$1==":"c){if($2!="-"||NF!=3)exit 1;next}
    h=$2;validhook=(t=="raw"&&(h=="PREROUTING"||h=="OUTPUT"))||(t=="filter"&&(h=="ufw-before-input"||h=="ufw-before-output"||h=="ufw-before-forward"));
    if((validhook&&($0=="-A "h" -j "c||((h=="PREROUTING"||h=="ufw-before-input")&&$0=="-A "h" -m set --match-set "s" src -j DROP")))||((t=="raw"||t=="filter")&&($0=="-A "c" -m set --match-set "s" src -j DROP"||$0=="-A "c" -m set --match-set "s" dst -j DROP")))next;
    if($1=="-A")for(i=2;i<=NF;i++)if($i==c||$i==s)exit 1;print;if($0=="COMMIT")t=""}' "$src" > "$dest"
}
load_old(){ : > "$WORK/old.list"; SNAP_LEVEL=''; SNAP_URL=''; SNAP_TIME=0
    if [[ -e $SNAP || -L $SNAP ]]; then read_snapshot "$SNAP" "$WORK/old.list" || return 1
    elif legacy_list "$WORK/legacy.list"; then cp "$WORK/legacy.list" "$WORK/old.list" || return 1; SNAP_LEVEL=$LEVEL; SNAP_URL=$URL; fi
}
restore_runtime(){ load_old || return 1
    if [[ ! -s $WORK/old.list ]]; then log ERROR 'Нет подтверждённого снимка IPSUM.'; return 1; fi
    [[ $SNAP_LEVEL == "$LEVEL" && $SNAP_URL == "$URL" ]] || { log ERROR 'Уровень/URL не совпадает со снимком; требуется успешное обновление.'; return 1; }
    replace_lists "$WORK/old.list" || return 1; commit_lists
    if (( $(date +%s)-SNAP_TIME>172800 )); then log WARNING 'Сохранённый список старше 48 часов или дата неизвестна.'; fi
}
update_runtime(){ load_old || return 1
    if ! fetch_list "$WORK/old.list" "$WORK/new.snapshot"; then
        log ERROR 'Загрузка/проверка списка не прошла; прежний список сохранён.'
        if [[ -s $WORK/old.list && $SNAP_LEVEL == "$LEVEL" && $SNAP_URL == "$URL" ]]; then restore_runtime && ensure_rules || :; fi
        return 1
    fi
    # Сначала гарантируем наборы, затем правила; при ошибке не фиксируем новый снимок.
    replace_lists "$WORK/new.list" || return 1
    if ! ensure_rules; then undo_swaps || :; return 1; fi
    if ! cmp -s "$WORK/new.snapshot" "$SNAP" && ! atomic "$WORK/new.snapshot" "$SNAP"; then undo_swaps || :; return 1; fi
    commit_lists; log SUCCESS "IPSUM: уровень $LEVEL, записей $(count "$WORK/new.list"), режим $MODE."
}
# На регулярной проверке не скачиваем список. При необходимости восстанавливаем
# наборы из проверенного снимка и восстанавливаем только свои правила.
set_size(){ local n=$1 result; result=$(ipset list -t "$n") || return 1; awk -F": " '/^Number of entries: [0-9]+$/{print $2;found++} END{if(found!=1)exit 1}' <<< "$result"; }
heal_runtime(){ local n expected header l u ts hash extra
    # Быстрая проверка: не перечисляем и не сортируем сотни тысяч адресов каждые две минуты.
    if safe_file "$SNAP" && [[ -s $SNAP ]] && IFS=$'\t' read -r header l u ts hash extra < "$SNAP" && [[ $header == IPSUMv2 && $l == "$LEVEL" && $u == "$URL" && $hash =~ ^[a-f0-9]{64}$ && $ts =~ ^(0|[1-9][0-9]{0,11})$ && -z $extra ]]; then
        expected=$(count "$SNAP") || return 1; expected=$((expected-1))
        n=$(set_size "$SET4" 2>/dev/null || true)
        if [[ $n == "$expected" ]] && ((expected>0)); then ensure_rules; return; fi
    fi
    restore_runtime && ensure_rules
}
cron_read(){ local out=$1; if crontab -l > "$out" 2> "$WORK/cron.err"; then return 0; fi; grep -qi 'no crontab' "$WORK/cron.err" || return 1; : > "$out"; }
cron_edit(){ awk -v s="$S" '
    /^[ \t]*#/ {print;next}
    index($0,s){if($1~/^[0-9]+$/&&$2~/^[0-9]+$/&&$3=="*"&&$4=="*"&&$5=="*"&&$6==s&&(NF==6||(NF==9&&$7==">>"&&$8=="/var/log/blocklist_update.log"&&$9=="2>&1")||(NF==10&&$7=="update"&&$8==">>"&&$9=="/var/log/blocklist_update.log"&&$10=="2>&1")))next; print "Неизвестное задание IPSUM: "$0 > "/dev/stderr";exit 1}
    {print}
    END{}' "$1" > "$2" || return 1
    if [[ ${3:-install} != uninstall ]]; then printf '15 3 * * * %s update >> %s 2>&1\n' "$S" "$LOG" >> "$2"; fi
}
# Создание наборов до восстановления файрвола, проверка правил после него.
units_prepare(){ local dir=$1
    cat > "$dir/ipsum-ipset.service" <<EOF
[Unit]
Description=Restore IPSUM sets before firewall
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target ufw.service netfilter-persistent.service iptables.service ip6tables.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$S restore
TimeoutStartSec=180
[Install]
WantedBy=multi-user.target
EOF
    cat > "$dir/ipsum-rules.service" <<EOF
[Unit]
Description=Check IPSUM firewall rules
Requires=ipsum-ipset.service
After=ipsum-ipset.service ufw.service netfilter-persistent.service iptables.service ip6tables.service
[Service]
Type=oneshot
ExecStart=$S ensure-rules
TimeoutStartSec=180
[Install]
WantedBy=multi-user.target
EOF
    cat > "$dir/ipsum-rules.timer" <<'EOF'
[Unit]
Description=Check IPSUM protection every two minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=15s
Unit=ipsum-rules.service
[Install]
WantedBy=timers.target
EOF
    cat > "$dir/ipsum-update.service" <<EOF
[Unit]
Description=Update IPSUM on boot
After=network-online.target ipsum-rules.service
Wants=network-online.target
Requires=ipsum-ipset.service
[Service]
Type=oneshot
ExecStart=$S update
TimeoutStartSec=240
[Install]
WantedBy=multi-user.target
EOF
}
UNITS=(ipsum-ipset.service ipsum-rules.service ipsum-rules.timer ipsum-update.service)
rollback_install(){ local t u state
    warn "Установка не завершена. Восстанавливаю прежние настройки."
    if ((UNITS_CHANGED)); then systemctl stop ipsum-rules.timer >/dev/null 2>&1 || :; fi
    if ((RULES_CHANGED)); then for t in raw filter; do apply_rules "$t" "$BACKUP/owned.$t" || warn "Не восстановлены правила $t"; done; fi
    if ((SETS_CHANGED)); then undo_swaps || warn 'Не полностью восстановлены наборы.'; fi
    if ((CRON_CHANGED)); then
        if cron_read "$WORK/cron.rollback" && cmp -s "$WORK/cron.rollback" "$WORK/cron.new"; then crontab "$BACKUP/crontab" || warn 'Не восстановлен crontab.'
        elif ! cmp -s "$WORK/cron.rollback" "$BACKUP/crontab"; then warn 'Crontab изменён параллельно; копия сохранена.'; fi
    fi
    rollback_files
    if ((UNITS_CHANGED)); then
        systemctl daemon-reload || warn 'Не выполнен daemon-reload.'
        for u in "${UNITS[@]}"; do state=$(cat "$BACKUP/$u.enabled" 2>/dev/null || true); case $state in enabled|enabled-runtime) systemctl enable "$u" >/dev/null 2>&1 || warn "Не восстановлен автозапуск $u";; *) systemctl disable "$u" >/dev/null 2>&1 || :;; esac; done
        for u in "${UNITS[@]}"; do if [[ $(cat "$BACKUP/$u.active" 2>/dev/null || true) == active ]]; then systemctl start --no-block "$u" || warn "Не восстановлено активное состояние $u"; fi; done
    fi
    warn "Резервные копии: $BACKUP. Установленные APT-пакеты не удалялись."
}
finish(){ local rc=$?; trap - EXIT; set +e
    if ((rc!=0 && ROLLBACK)); then
        local n; for n in "${UNINSTALL_DESTROYED[@]}"; do ipset restore < "$BACKUP/$n.save" || warn "Не восстановлен набор $n"; done
        rollback_install; elif ((${#SWAPS[@]})); then undo_swaps; fi
    cleanup_temps; [[ -z $WORK ]] || rm -rf -- "$WORK"; exit "$rc"
}
# Конфигурация создаётся только после успешной загрузки и проверки списка.

# Однократный вывод общего набора из эксплуатации после перехода обоих потребителей.
retire_bad_ips(){ (
    local d=$1 p i=0 f mode listing table n live4 live6
    local -a changed=() prepared=() originals=()
    mkdir -m 700 -- "$d" || return 1
    safe_file /run/lock/bad-ips-migration.lock || return 1
    exec 6>/run/lock/bad-ips-migration.lock
    flock -w 60 6 || return 1
    # Если второй старый установщик ещё работает с общим набором, не отключаем его защиту.
    p=/usr/local/bin/update-blocklist.sh
    if [[ -f $p ]] && grep -q 'bad_ips' "$p" && ! grep -Fxq 'SET4=ipsum_v4' "$p"; then
        warn 'bad_ips пока используется старым IPSUM. Обновите IPSUMInstaller для завершения миграции.'
        return 0
    fi
    for p in /etc/fail2ban/jail.conf /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.conf /etc/fail2ban/jail.d/*.local; do
        [[ -f $p ]] || continue
        if awk '$0 !~ /^[[:space:]]*([#;]|$)/ && /(^|[^[:alnum:]_])bad_ips([^[:alnum:]_]|$)/ {found=1} END{exit !found}' "$p"; then
            warn 'bad_ips пока указан в конфигурации Fail2Ban. Обновите NginxCaddyJail для завершения миграции.'
            return 0
        fi
    done
    # Разрешены только два точных правила прежних установщиков и записи самого ipset.
    clean_bad_ips(){ awk -v kind="$1" -v ver="$2" '
        /^\*/ {t=substr($0,2)}
        /^[[:space:]]*#/ {print;next}
        {
            ref=0
            for(i=1;i<=NF;i++){x=$i;gsub(/"/,"",x);if(x=="bad_ips")ref=1}
            if(ref){
                if(kind=="sets" && ($1=="create"||$1=="add") && $2=="bad_ips")next
                if(kind=="rules" && ver==4 && ((t=="raw"&&$0=="-A PREROUTING -m set --match-set bad_ips src -j DROP")||(t=="filter"&&$0=="-A ufw-before-input -m set --match-set bad_ips src -j DROP")))next
                print "Неизвестная ссылка на bad_ips: "$0 > "/dev/stderr";exit 1
            }
            print;if($0=="COMMIT")t=""
        }' "$3" > "$4"; }
    live4=$d/live.v4; live6=$d/live.v6
    iptables-save > "$live4" && ip6tables-save > "$live6" || return 1
    clean_bad_ips rules 4 "$live4" "$d/live.clean.v4" && clean_bad_ips rules 6 "$live6" "$d/live.clean.v6" || return 1
    for p in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/after.rules /etc/ufw/after6.rules; do
        safe_file "$p" || return 1
        [[ -f $p ]] || continue
        cp -a -- "$p" "$d/orig.$i" || return 1
        mode=rules; f=4
        case "$p" in */ipsets) mode=sets;; *6.rules|*.v6) f=6;; esac
        clean_bad_ips "$mode" "$f" "$d/orig.$i" "$d/new.$i" || return 1
        if ! cmp -s "$d/orig.$i" "$d/new.$i"; then
            changed+=("$p"); originals+=("$d/orig.$i"); prepared+=("$d/new.$i")
        fi
        i=$((i+1))
    done
    listing=$(ipset list -n) || return 1
    if grep -Fxq bad_ips <<< "$listing"; then
        ipset save bad_ips > "$d/bad_ips.save" || return 1
    fi
    for i in "${!changed[@]}"; do
        p=${changed[i]}
        cmp -s "$p" "${originals[i]}" || return 1
        atomic "${prepared[i]}" "$p" "$(stat -c %a "$p")" || return 1
    done
    for table in raw filter; do
        if [[ $table == raw ]]; then f=PREROUTING; else f=ufw-before-input; fi
        n=$(awk -v t="$table" -v h="$f" '/^\*/{s=substr($0,2)} s==t&&$0=="-A "h" -m set --match-set bad_ips src -j DROP"{n++} END{print n+0}' "$live4") || return 1
        for ((i=0;i<n;i++)); do
            iptables -w 10 -t "$table" -D "$f" -m set --match-set bad_ips src -j DROP || return 1
        done
    done
    listing=$(ipset list -n) || return 1
    if grep -Fxq bad_ips <<< "$listing"; then
        # Не очищаем набор перед destroy: при сторонней ссылке ядро сохранит его целиком.
        ipset destroy bad_ips || return 1
        ok 'Старый общий набор bad_ips уничтожен.'
    fi
    listing=$(ipset list -n) || return 1
    if grep -Fxq bad_ips <<< "$listing"; then return 1; fi
    return 0
); }

install_main(){ local prev_mode='' prev_level='' prev_url='' prev_min='' a def u t f need=() boot=0 old=0 state
    INSTALLING=1
    # Экран установки.
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'IPSUMInstaller' 'Защита от адресов из списка IPSUM' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
    else
        printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'IPSUMInstaller' 'Защита от адресов из списка IPSUM' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
    fi
    safe_file "$LOG" || die 'Небезопасный журнал.'
    if [[ -e $CONF || -L $CONF ]]; then read_config "$CONF" || die 'Некорректная или небезопасная конфигурация.'; prev_mode=$MODE; prev_level=$LEVEL; prev_url=$LIST_URL; prev_min=$MIN_ENTRIES; old=1
    elif [[ -f $S ]]; then safe_file "$S" || die 'Небезопасный старый updater.'; prev_mode=$(sed -n 's/^MODE="\(ufw\|iptables\)".*/\1/p' "$S" | head -n1); prev_level=$(sed -n 's|.*levels/\([1-8]\)\.txt.*|\1|p' "$S" | head -n1); old=1; fi
    printf 'Область блокировки: входящий, исходящий и транзитный IPv4\n\n  1. UFW\n  2. iptables (RAW)\n\n'
    def=2; [[ $prev_mode != ufw ]] || def=1; read -r -p "Выберите файрвол [1–2, Enter = $def]: " a || die 'Ввод прерван.'; case ${a:-$def} in 1) MODE=ufw;; 2) MODE=iptables;; *) die 'Неверный режим.';; esac
    def=${prev_level:-3}; read -r -p "Уровень IPSUM [1-8, Enter = $def]: " a || die 'Ввод прерван.'; LEVEL=${a:-$def}; [[ $LEVEL =~ ^[1-8]$ ]] || die 'Неверный уровень.'
    LIST_URL=$prev_url; if [[ -n $prev_url ]]; then info "Сохранён пользовательский URL: $prev_url"; if [[ $LEVEL != "$prev_level" ]]; then ask 'Сохранить пользовательский URL при смене уровня?' || LIST_URL=''; fi; fi
    URL=${LIST_URL:-$BASE/$LEVEL.txt}; MIN_ENTRIES=$(min_for "$LEVEL"); if [[ $LEVEL == "$prev_level" && -n $prev_min && $prev_min != 100 ]]; then MIN_ENTRIES=$prev_min; fi
    if [[ $MODE == ufw ]]; then ufw_active || die 'UFW не активен. Автоматически включать его не буду; сначала настройте доступ SSH.'; fi
    info 'Перед применением правил убедитесь в доступности консоли VPS.'
    if [[ -f $UNIT_DIR/ipsum-update.service ]]; then if systemctl is-enabled --quiet ipsum-update.service; then boot=1; fi; info "Обновление при загрузке: $([[ $boot == 1 ]] && echo включено || echo выключено)."; else if ask 'Скачивать новый список при загрузке VPS?'; then boot=1; fi; fi
    private_dir "$CONF_DIR/backup" || die 'Небезопасный каталог резервных копий.'; BACKUP=$(mktemp -d "$CONF_DIR/backup/install.XXXXXXXX") || die 'Не удалось создать резервную копию.'
    for f in "$S" "$CONF" "$SNAP" /etc/logrotate.d/ipsum-protection; do backup_file "$f" || die "Не удалось сохранить $f"; done
    for f in /etc/ufw/before.rules /etc/iptables/rules.v4; do if [[ -e $f || -L $f ]]; then backup_file "$f" || die "Не удалось сохранить $f"; fi; done
    for u in "${UNITS[@]}"; do backup_file "$UNIT_DIR/$u" || die "Не удалось сохранить $u"; systemctl is-enabled "$u" > "$BACKUP/$u.enabled" 2>/dev/null || :; systemctl is-active "$u" > "$BACKUP/$u.active" 2>/dev/null || :; done
    if command -v crontab >/dev/null; then cron_read "$BACKUP/crontab" || die 'Не удалось прочитать crontab.'; else : > "$BACKUP/crontab"; fi
    if command -v iptables-save >/dev/null; then iptables-save > "$BACKUP/iptables-save.v4" || die 'Не удалось сохранить IPv4-правила.'; fi
    if command -v ipset >/dev/null; then for f in "$SET4" bad_ips; do if set_exists "$f"; then ipset save "$f" > "$BACKUP/$f.save" || die "Не удалось сохранить $f"; else [[ $? == 1 ]] || die 'Не удалось получить список ipset.'; fi; done; fi
    info "Резервная копия: $BACKUP"
    for f in ipset iptables curl crontab logrotate; do if ! command -v "$f" >/dev/null; then case $f in crontab) need+=(cron);; *) need+=("$f");; esac; fi; done
    if ((${#need[@]})); then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${need[@]}" || die 'Ошибка установки зависимостей.'; fi
    for f in ipset iptables iptables-restore curl crontab logrotate; do command -v "$f" >/dev/null || die "Нет команды $f."; done
    for f in "${need[@]}"; do
        if [[ $f == cron ]]; then systemctl enable --now cron.service || die 'Не удалось включить cron.'; fi
    done
    systemctl is-active --quiet cron.service || die 'Служба cron не активна.'
    systemctl is-enabled --quiet cron.service || die 'Cron не включён в автозагрузку.'
    for t in raw filter; do get_rules "$t" "$BACKUP/owned.$t" || die "Неоднозначные правила IPSUM в $t."; done
    if [[ -f /etc/ufw/before.rules ]]; then edit_ufw /etc/ufw/before.rules "$WORK/before.rules" "$MODE" || die 'Не удалось безопасно подготовить UFW.'; elif [[ $MODE == ufw ]]; then die 'Нет before.rules.'; fi
    if [[ -f /etc/iptables/rules.v4 ]]; then edit_persistent /etc/iptables/rules.v4 "$WORK/rules.v4" || die 'Не удалось безопасно обработать сохранённые правила.'; fi
    cron_read "$WORK/cron.old" || die 'Ошибка чтения cron.'; cmp -s "$WORK/cron.old" "$BACKUP/crontab" || die 'Crontab изменился параллельно.'; cron_edit "$WORK/cron.old" "$WORK/cron.new" || die 'Не удалось подготовить cron.'
    load_old || die 'Повреждён существующий снимок; не перезаписываю автоматически.'
    if ! fetch_list "$WORK/old.list" "$WORK/new.snapshot"; then
        if [[ -s $WORK/old.list && $SNAP_LEVEL == "$LEVEL" && $SNAP_URL == "$URL" && -f $SNAP ]]; then warn 'Загрузка не удалась; используется подтверждённый снимок того же уровня и URL.'; cp "$SNAP" "$WORK/new.snapshot"; cp "$WORK/old.list" "$WORK/new.list"; else die 'Не удалось получить список выбранного уровня; старая защита не изменена.'; fi
    fi
    # До этого места действующие наборы и правила не менялись.
    ROLLBACK=1; SETS_CHANGED=1; replace_lists "$WORK/new.list" || die 'Не удалось загрузить ipset.'
    if [[ -f $WORK/before.rules ]]; then iptables-restore -w 10 --noflush --test < "$WORK/before.rules" || die 'Проверка before.rules не пройдена.'; fi
    RULES_CHANGED=1; ensure_rules || die 'Не удалось применить правила IPSUM.'
    if [[ -f $WORK/before.rules ]] && ! cmp -s "$WORK/before.rules" /etc/ufw/before.rules; then write_preserve "$WORK/before.rules" /etc/ufw/before.rules || die 'Не удалось сохранить UFW.'; fi
    if [[ -f $WORK/rules.v4 ]] && ! cmp -s "$WORK/rules.v4" /etc/iptables/rules.v4; then write_preserve "$WORK/rules.v4" /etc/iptables/rules.v4 || die 'Не удалось сохранить rules.v4.'; fi
    printf '# Конфигурация IPSUM Protection. Не является исполняемым скриптом.\nMODE=%s\nLEVEL=%s\nMIN_ENTRIES=%s\nLIST_URL=%s\n' "$MODE" "$LEVEL" "$MIN_ENTRIES" "$LIST_URL" > "$WORK/conf"
    write_install "$WORK/conf" "$CONF" && write_install "$WORK/new.snapshot" "$SNAP" || die 'Не удалось сохранить конфигурацию/снимок.'
    write_install "$SELF" "$S" 700 || die 'Не удалось установить updater.'
    cat > "$WORK/logrotate" <<EOF
$LOG {
    daily
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    create 0600 root root
}
EOF
    write_install "$WORK/logrotate" /etc/logrotate.d/ipsum-protection 644 || die 'Не удалось настроить logrotate.'
    units_prepare "$WORK" || die 'Не удалось подготовить службы.'
    local -a verify=(); for u in "${UNITS[@]}"; do verify+=("$WORK/$u"); done
    systemd-analyze verify "${verify[@]}" || die 'Проверка systemd-юнитов не пройдена.'
    UNITS_CHANGED=1; for u in "${UNITS[@]}"; do if [[ $u != ipsum-update.service || $boot == 1 || -f $UNIT_DIR/$u ]]; then write_install "$WORK/$u" "$UNIT_DIR/$u" 644 || die "Не удалось записать $u"; fi; done
    systemctl daemon-reload || die 'Ошибка daemon-reload.'
    systemctl enable ipsum-ipset.service ipsum-rules.service ipsum-rules.timer || die 'Не удалось включить службы.'
    if ((boot)); then systemctl enable ipsum-update.service && systemctl is-enabled --quiet ipsum-update.service || die 'Не удалось включить обновление при загрузке.'; fi
    cron_read "$WORK/cron.check" && cmp -s "$WORK/cron.check" "$WORK/cron.old" || die 'Crontab изменился параллельно.'
    CRON_CHANGED=1; crontab "$WORK/cron.new" && cron_read "$WORK/cron.check" && cmp -s "$WORK/cron.check" "$WORK/cron.new" || die 'Не удалось подтвердить cron.'
    for u in ipsum-ipset.service ipsum-rules.service ipsum-rules.timer; do systemctl is-enabled --quiet "$u" || die "Автозапуск $u не подтверждён."; done
    # Службы стартуют после освобождения общей блокировки; здесь проверяем их результат вручную.
    ensure_rules && read_set "$SET4" "$WORK/final.set" 1 && cmp -s "$WORK/new.list" "$WORK/final.set" || die 'Итоговая проверка защиты не пройдена.'
    # Таймер запускается без ожидания oneshot, иначе возможна взаимная блокировка.
    systemctl start ipsum-rules.timer && systemctl is-active --quiet ipsum-rules.timer || die 'Таймер не запущен.'
    ROLLBACK=0; UNINSTALL_DESTROYED=(); commit_lists
    retire_bad_ips "$BACKUP/retire-bad-ips" || die 'Новая защита работает, но удаление bad_ips не завершено. Проверьте ссылки и повторите обновление.'
    ok "IPSUM Protection настроен: уровень $LEVEL, $(count "$WORK/new.list") записей, $MODE."
    rm -rf --one-file-system -- "$BACKUP" || die 'Не удалось удалить временную копию.'
    info 'Обновление ежедневно в 03:15; проверка правил каждые 2 минуты.'
}
uninstall_main(){
    local f u t n p answer fragment dropins
    local -a files=() units=() sets=()
    safe_file "$CONF" && safe_file "$S" || die 'Небезопасные файлы.'
    [[ ! -f $CONF ]] || read_config "$CONF" || die 'Не подтверждена конфигурация.'
    [[ ! -f $S ]] || grep -Fxq '# IPSUM Protection: независимые ipset, UFW/iptables и безопасное обновление списка.' "$S" || die 'Сначала обновите старую установку.'
    mkdir "$WORK/expected"; units_prepare "$WORK/expected" || die 'Не удалось подготовить проверку служб.'
    for u in "${UNITS[@]}"; do
        f="$UNIT_DIR/$u"; safe_file "$f" || die "Небезопасный файл $f"
        fragment=$(systemctl show -p FragmentPath --value "$u") || die "Не удалось проверить $u"
        dropins=$(systemctl show -p DropInPaths --value "$u") || die "Не удалось проверить $u"
        [[ -z $dropins && ( -z $fragment || $fragment == "$f" ) ]] || die "Сторонняя конфигурация $u"
        if [[ -f $f ]]; then cmp -s "$f" "$WORK/expected/$u" || die "Изменённый юнит $u"; units+=("$u"); files+=("$f"); fi
    done
    files+=("$S" "$CONF" "$SNAP" "$ATTEMPT" "$STATE_DIR/ipsets.save" "$STATE_DIR/level" /etc/logrotate.d/ipsum-protection)
    for f in "${files[@]}"; do safe_file "$f" || die "Небезопасный путь $f"; done
    for p in /etc/iptables/ipsets /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/after.rules /etc/ufw/after6.rules /etc/iptables/rules.v6 /etc/ufw/before6.rules; do
        safe_file "$p" || die "Небезопасный путь $p"
        if [[ -f $p ]] && grep -v '^[[:space:]]*#' "$p" | grep -Eq '(^|[[:space:]])(ipsum_v4|IPSUM-BLOCK)([[:space:]]|$)'; then die "Сторонняя ссылка в $p"; fi
    done
    for t in raw filter; do get_rules "$t" "$WORK/owned.$t" || die "Чужие правила $t"; done
    if [[ -f /etc/ufw/before.rules ]]; then safe_file /etc/ufw/before.rules && edit_ufw /etc/ufw/before.rules "$WORK/ufw.new" iptables && iptables-restore -w 10 --noflush --test < "$WORK/ufw.new" || die 'Ошибка проверки UFW.'; fi
    if [[ -f /etc/iptables/rules.v4 ]]; then safe_file /etc/iptables/rules.v4 && edit_persistent /etc/iptables/rules.v4 "$WORK/persist.new" && iptables-restore -w 10 --test < "$WORK/persist.new" || die 'Ошибка проверки persistent.'; fi
    cron_read "$WORK/cron.old" && cron_edit "$WORK/cron.old" "$WORK/cron.new" uninstall || die 'Ошибка проверки cron.'
    for n in "$SET4"; do
        if set_exists "$n"; then sets+=("$n"); else [[ $? == 1 ]] || die "Не удалось проверить $n"; fi
    done
    info 'Удаляются собственные правила, наборы, cron, службы, файлы, журналы и все копии. bad_ips и общий firewall сохраняются.'
    read -r -p 'Подтвердите удаление [y/N]: ' answer || die 'Ввод прерван.'
    [[ $answer == y || $answer == Y ]] || { info 'Удаление отменено.'; return 0; }
    private_dir "$CONF_DIR" && private_dir "$CONF_DIR/backup" || die 'Небезопасный каталог копий.'
    BACKUP=$(mktemp -d "$CONF_DIR/backup/uninstall.XXXXXXXX") || die 'Не удалось создать копию.'
    for f in "${files[@]}" /etc/ufw/before.rules /etc/iptables/rules.v4; do backup_file "$f" || die "Не удалось сохранить $f"; done
    cp "$WORK/cron.old" "$BACKUP/crontab" || die 'Не удалось сохранить cron.'
    for t in raw filter; do cp "$WORK/owned.$t" "$BACKUP/owned.$t" || die 'Не удалось сохранить правила.'; done
    for u in "${UNITS[@]}"; do systemctl is-enabled "$u" > "$BACKUP/$u.enabled" 2>/dev/null || :; systemctl is-active "$u" > "$BACKUP/$u.active" 2>/dev/null || :; done
    for n in "${sets[@]}"; do ipset save "$n" > "$BACKUP/$n.save" || die "Не сохранён $n"; done
    ROLLBACK=1; UNITS_CHANGED=1
    for u in ipsum-rules.timer ipsum-update.service ipsum-rules.service ipsum-ipset.service; do
        [[ ! -f $UNIT_DIR/$u ]] || { systemctl stop "$u" && systemctl disable "$u"; } || die "Не остановлен $u"
    done
    cron_read "$WORK/cron.check" && cmp -s "$WORK/cron.old" "$WORK/cron.check" || die 'Crontab изменился параллельно.'
    CRON_CHANGED=1; crontab "$WORK/cron.new" && cron_read "$WORK/cron.check" && cmp -s "$WORK/cron.new" "$WORK/cron.check" || die 'Не подтверждён cron.'
    if [[ -f $WORK/ufw.new ]]; then cmp -s /etc/ufw/before.rules "$BACKUP/_etc_ufw_before.rules" && atomic_preserve "$WORK/ufw.new" /etc/ufw/before.rules || die 'Не обновлён UFW.'; CHANGED_FILES+=(/etc/ufw/before.rules); fi
    if [[ -f $WORK/persist.new ]]; then cmp -s /etc/iptables/rules.v4 "$BACKUP/_etc_iptables_rules.v4" && atomic_preserve "$WORK/persist.new" /etc/iptables/rules.v4 || die 'Не обновлён persistent.'; CHANGED_FILES+=(/etc/iptables/rules.v4); fi
    RULES_CHANGED=1; : > "$WORK/empty"
    for t in raw filter; do apply_rules "$t" "$WORK/empty" || die "Не удалены правила $t"; done
    for n in "${sets[@]}"; do ipset list -t "$n" | grep -Eq '^References:[[:space:]]*0[[:space:]]*$' || die "Сторонняя ссылка $n"; done
    for n in "${sets[@]}"; do ipset destroy "$n" || die "Не удалён $n"; UNINSTALL_DESTROYED+=("$n"); done
    for f in "${files[@]}"; do
        if [[ -e $f ]]; then CHANGED_FILES+=("$f"); rm -- "$f" || die "Не удалён $f"; fi
    done
    systemctl daemon-reload || die 'Ошибка daemon-reload.'
    for u in "${UNITS[@]}"; do if systemctl is-active --quiet "$u" || systemctl is-enabled --quiet "$u"; then die "Осталась служба $u"; fi; done
    ROLLBACK=0; UNINSTALL_DESTROYED=()
    shopt -s nullglob
    for f in "$LOG" "$LOG".[0-9]*; do
        [[ $f == "$LOG" || $f =~ \.([0-9]+)(\.gz)?$ ]] || continue
        safe_file "$f" && rm -f -- "$f" || die "Не удалён журнал $f"
    done
    shopt -u nullglob
    for p in "$STATE_DIR" "$CONF_DIR"; do [[ ! -e $p && ! -L $p ]] || { trusted_dir "$p" && ! mountpoint -q "$p" && rm -rf --one-file-system -- "$p"; } || die "Не удалён $p"; done
    ok 'IPSUM и собственные данные удалены.'
}
main(){ local cmd=${1:-}; [[ $EUID == 0 ]] || die 'Запустите от имени root.'
    SELF=$(readlink -f -- "${BASH_SOURCE[0]}") || die 'Не удалось определить путь к скрипту.'
    if [[ -z $cmd ]]; then if [[ ${0##*/} == update-blocklist.sh ]]; then cmd=update; else cmd=install; fi; fi
    for f in flock awk sort sha256sum stat mktemp install systemctl; do command -v "$f" >/dev/null || die "Нет команды $f."; done
    [[ -d /run/systemd/system ]] || die 'Требуется systemd.'
    trusted_dir /run && safe_file /run/ipsum.lock || die 'Небезопасная блокировка.'
    exec 9>/run/ipsum.lock; flock -w 120 9 || die 'Другой экземпляр IPSUM занят.'
    WORK=$(mktemp -d) || die 'Не удалось создать временный каталог.'; trap finish EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    if [[ $cmd != --uninstall ]]; then private_dir "$CONF_DIR" && private_dir "$STATE_DIR" || die 'Небезопасный каталог IPSUM.'; else
        for f in "$CONF_DIR" "$STATE_DIR"; do [[ ! -e $f && ! -L $f ]] || trusted_dir "$f" || die "Небезопасный каталог $f"; done
    fi
    case $cmd in --uninstall) [[ $# == 1 ]] || die 'Лишние аргументы.'; uninstall_main;; install|--install) install_main;; update|restore|ensure-rules) read_config "$CONF" || die 'Некорректная конфигурация IPSUM.'; case $cmd in update) update_runtime;; restore) restore_runtime;; ensure-rules) heal_runtime;; esac || die "Ошибка операции $cmd.";; *) die 'Использование: скрипт [install|update|restore|ensure-rules]';; esac
}
main "$@"
IPSUM_CORE_BASH
bash "$work/core.sh" "$@"
