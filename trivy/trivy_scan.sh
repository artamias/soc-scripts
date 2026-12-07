#!/bin/bash
set -euo pipefail

REPORT_DIR="/var/log/trivy"
RAW_JSON="$REPORT_DIR/trivy-report.json"
SOC_LOG="$REPORT_DIR/trivy.log"

# Directory project yg di scan
APPS_DIR=(
    "/home/apps-hris/be"
    "/home/apps-hris/fe"
)

# Scan setiap directory
for APP in "${APPS_DIR[@]}"; do

    if [[ ! -d "$APP" ]]; then
        echo "[WARNING] Directory tidak ditemukan: $APP"
        continue
    fi

    echo "[INFO] Scanning: $APP"

    # Scan filesystem/OS Package
    trivy fs \
        --format json \
        --output "$RAW_JSON" \
        "$APP"

    # Flatten hasil scan menjadi JSON dan append ke Wazuh Log
    jq -c --arg project "$APP" '
        . as $root
        | $root.Metadata as $meta
        | $root.ReportID as $scan_id
        | $root.CreatedAt as $scan_time
        | $root.Results[]
        | . as $result
        | ($result.Packages // []) as $pkgs
        | ($result.Vulnerabilities // [])[]
        | . as $vuln
        | ($pkgs | map(select(.ID == $vuln.PkgID)))[0] as $pkg
        | {
            scan_id:           $scan_id,
            scan_timestamp:    $scan_time,
            project:           $project,
            repo:              $meta.RepoURL,
            branch:            $meta.Branch,
            commit:            $meta.Commit,
            target:            $result.Target,
            type:              $result.Type,
            package:           $vuln.PkgName,
            installed_version: $vuln.InstalledVersion,
            fixed_version:     ($vuln.FixedVersion // "none"),
            relationship:      ($pkg.Relationship // "unknown"),
            vulnerability_id:  $vuln.VulnerabilityID,
            severity:          $vuln.Severity,
            status:            ($vuln.Status // "unknown"),
            title:             $vuln.Title,
            cwe:               ($vuln.CweIDs // []),
            published_date:    ($vuln.PublishedDate // "unknown"),
            primary_url:       $vuln.PrimaryURL
        }
    ' "$RAW_JSON" >> "$SOC_LOG"

    echo "[INFO] Completed: $APP"

done

echo "[INFO] All scans completed."