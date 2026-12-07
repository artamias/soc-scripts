
#!/bin/sh

WPYTHON_BIN="framework/python/bin/python3"

SCRIPT_PATH_NAME="$0"
DIR_NAME="$(cd "$(dirname "$SCRIPT_PATH_NAME")" && pwd -P)"
SCRIPT_NAME="$(basename "$SCRIPT_PATH_NAME")"

case "$DIR_NAME" in
    */bin | */integrations)
        WAZUH_PATH="$(cd "$DIR_NAME/.." && pwd)"
        ;;
    *)
        echo "Invalid integration directory: $DIR_NAME" >&2
        exit 1
        ;;
esac

PYTHON_SCRIPT="${DIR_NAME}/${SCRIPT_NAME}.py"

exec "${WAZUH_PATH}/${WPYTHON_BIN}" "${PYTHON_SCRIPT}" "$@"