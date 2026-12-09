#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/lib/isip_waf_config.sh
#
# revision history:
#
# 20261103 (NE): initial version
#
# This library provides common configuration functions for
# the ISIP Web Application Firewall management system.
#
# It reads environment manifests as literal data, validates
# configuration names and TCP ports, and provides a common
# interface for retrieving configuration settings.
#
# This library must be sourced by trusted WAFctl utilities.
# Environment manifests must never be sourced or executed.
#
# All functions return zero on success and nonzero on failure.
#------------------------------------------------------------------------------

# validate an environment or candidate name:
#  The first argument contains the requested name.
#  Only alphanumeric characters, underscores, and hyphens
#  are permitted.
#
waf_config_valid_name() {

    # store the requested name
    #
    local name="$1"

    # verify that the name contains permitted characters
    #
    [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]]
}

# validate a canonical TCP port:
#  The first argument contains the port number.
#  Valid values range from 1 through 65535.
#
waf_config_valid_port() {

    # store the requested port
    #
    local port="$1"

    # require a decimal integer without leading zeros
    #
    if [[ ! "$port" =~ ^[1-9][0-9]*$ ]]; then

        # reject invalid port notation
        #
        return 1
    fi

    # reject values longer than five digits
    #
    if (( ${#port} > 5 )); then

        # reject the invalid port
        #
        return 1
    fi

    # reject values outside the TCP port range
    #
    if (( 10#$port > 65535 )); then

        # reject the invalid port
        #
        return 1
    fi

    # report successful port validation
    #
    return 0
}

# load a configuration manifest:
#  The first argument contains the manifest file path.
#  The second argument names an existing associative array.
#
#  Blank lines and comments are ignored.
#  Settings must use the literal format WAF_KEY="value".
#  Duplicate settings and malformed assignments are rejected.
#  Values are never evaluated as shell expressions.
#
waf_config_load() {

    # store the manifest path
    #
    local manifest="$1"

    # store the destination array name
    #
    local array_name="$2"

    # initialize the current input line
    #
    local line=""

    # initialize the setting name
    #
    local key=""

    # initialize the setting value
    #
    local setting_value=""

    # require a valid destination variable name
    #
    if [[ ! "$array_name" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then

        # report the invalid destination
        #
        printf 'error: invalid configuration array name\n' >&2

        # return failure
        #
        return 1
    fi

    # require a readable regular manifest without a symbolic link
    #
    if [[ ! -f "$manifest" || ! -r "$manifest" ||
          -L "$manifest" ]]; then

        # report the unavailable manifest
        #
        printf 'error: manifest unavailable: %s\n' "$manifest" >&2

        # return failure
        #
        return 1
    fi

    # reference the caller's associative array
    #
    local -n settings="$array_name"

    # clear previously loaded settings
    #
    settings=()

    # read each manifest line without executing its contents
    #
    while IFS= read -r line || [[ -n "$line" ]]; do

        # ignore empty lines
        #
        if [[ -z "$line" ]]; then

            # continue reading the manifest
            #
            continue
        fi

        # ignore comment lines
        #
        if [[ "$line" =~ ^[[:space:]]*# ]]; then

            # continue reading the manifest
            #
            continue
        fi

        # require a literal double-quoted assignment
        #
        if [[ ! "$line" =~ ^(WAF_[A-Z0-9_]+)=\"([^\"]*)\"$ ]]; then

            # report malformed configuration syntax
            #
            printf 'error: malformed manifest assignment\n' >&2

            # return failure
            #
            return 1
        fi

        # extract the setting name
        #
        key="${BASH_REMATCH[1]}"

        # extract the setting value
        #
        setting_value="${BASH_REMATCH[2]}"

        # reject duplicate definitions
        #
        if [[ -v "settings[$key]" ]]; then

            # report the duplicate setting
            #
            printf 'error: duplicate setting: %s\n' "$key" >&2

            # return failure
            #
            return 1
        fi

        # store the literal setting value
        #
        settings["$key"]="$setting_value"

    # read the selected manifest file
    #
    done < "$manifest"

    # report successful configuration loading
    #
    return 0
}

# retrieve a configuration setting:
#  The first argument names the associative array.
#  The second argument identifies the setting.
#  The setting value is written to standard output.
#
waf_config_get() {

    # store the configuration array name
    #
    local array_name="$1"

    # store the requested setting name
    #
    local key="$2"

    # validate the destination array name
    #
    if [[ ! "$array_name" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then

        # reject the invalid array reference
        #
        return 1
    fi

    # validate the setting name
    #
    if [[ ! "$key" =~ ^WAF_[A-Z0-9_]+$ ]]; then

        # reject the invalid setting name
        #
        return 1
    fi

    # reference the configuration array
    #
    local -n settings="$array_name"

    # reject an undefined setting
    #
    if [[ ! -v "settings[$key]" ]]; then

        # report the unavailable setting
        #
        return 1
    fi

    # return the literal setting value
    #
    printf '%s\n' "${settings[$key]}"

    # report successful retrieval
    #
    return 0
}

# verify that a configuration setting exists:
#  The first argument names the associative array.
#  The second argument identifies the setting.
#  An empty but defined setting counts as present.
#
waf_config_has() {

    # store the configuration array name
    #
    local array_name="$1"

    # store the requested setting name
    #
    local key="$2"

    # validate the configuration array name
    #
    if [[ ! "$array_name" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then

        # reject the invalid array reference
        #
        return 1
    fi

    # validate the setting name
    #
    if [[ ! "$key" =~ ^WAF_[A-Z0-9_]+$ ]]; then

        # reject the invalid setting name
        #
        return 1
    fi

    # reference the configuration array
    #
    local -n settings="$array_name"

    # check whether the setting is defined
    #
    [[ -v "settings[$key]" ]]
}

# verify that a configuration contains required settings:
#  The first argument names the associative array.
#  Remaining arguments identify the required settings.
#
waf_config_require() {

    # store the configuration array name
    #
    local array_name="$1"

    # remove the array name from the argument list
    #
    shift

    # initialize the current setting name
    #
    local key=""

    # verify that each required setting exists
    #
    for key in "$@"; do

        # check for the required setting
        #
        if ! waf_config_has "$array_name" "$key"; then

            # report the missing setting
            #
            printf 'error: required setting unavailable: %s\n' \
                "$key" >&2

            # return failure
            #
            return 1
        fi
    done

    # report successful required-setting validation
    #
    return 0
}

#
# end of file
