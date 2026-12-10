# The tools a server may deliver come last on PATH, also where PATH had them before, so a copy
# installed in the Sandbox wins.
_ortam_path=":${PATH-}:"
while :; do
    case $_ortam_path in
        *:/run/ortam-tools/bin:*) _ortam_path=${_ortam_path%%:/run/ortam-tools/bin:*}:${_ortam_path#*:/run/ortam-tools/bin:} ;;
        *) break ;;
    esac
done
_ortam_path=${_ortam_path#:}
_ortam_path=${_ortam_path%:}
export PATH="${_ortam_path:+$_ortam_path:}/run/ortam-tools/bin"
unset _ortam_path
# What ortam-guest adds to a login shell.
if [ -r /run/ortam/profile.sh ]; then
    . /run/ortam/profile.sh
fi
