#!/usr/bin/env bash
# AmISafe 2026 — one-line installer
set -e

echo "╔══════════════════════════════════════════════════════════╗"
echo "║          AmISafe 2026 — Installer                     ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Check Python 3.9+
python_cmd=""
for cmd in python3 python; do
    if command -v "$cmd" &>/dev/null; then
        ver=$("$cmd" -c 'import sys; print(sys.version_info >= (3,9))')
        if [ "$ver" = "True" ]; then
            python_cmd="$cmd"
            break
        fi
    fi
done

if [ -z "$python_cmd" ]; then
    echo "❌ Python 3.9+ required. Install it and re-run."
    exit 1
fi

echo "✓ Found Python: $python_cmd"

# Install nmap automatically if missing
if command -v nmap &>/dev/null; then
    echo "✓ nmap already installed — target scanning enabled."
else
    echo "⚡ nmap not found — installing automatically..."
    if [[ "$OSTYPE" == "linux-gnu"* || "$OSTYPE" == "linux-musl"* ]]; then
        if command -v apt-get &>/dev/null; then
            sudo apt-get install -y nmap
        elif command -v dnf &>/dev/null; then
            sudo dnf install -y nmap
        elif command -v yum &>/dev/null; then
            sudo yum install -y nmap
        elif command -v pacman &>/dev/null; then
            sudo pacman -S --noconfirm nmap
        elif command -v apk &>/dev/null; then
            sudo apk add nmap
        else
            echo "⚠  Could not detect package manager. Install nmap manually."
        fi
    elif [[ "$OSTYPE" == "darwin"* ]]; then
        if command -v brew &>/dev/null; then
            brew install nmap
        else
            echo "⚠  Homebrew not found. Install nmap manually: https://nmap.org/download"
        fi
    else
        echo "⚠  Windows detected — download nmap from https://nmap.org/download#windows"
        echo "   After installing, re-run this script."
    fi

    if command -v nmap &>/dev/null; then
        echo "✓ nmap installed successfully."
    else
        echo "⚠  nmap install failed — target scan mode will fall back to keyword matching."
    fi
fi

# Create virtual environment
echo ""
echo "Creating virtual environment..."
$python_cmd -m venv .venv

# Install pip dependencies
echo "Installing Python dependencies..."
.venv/bin/pip install -r requirements.txt --quiet

# Install the package
echo "Installing amisafe..."
.venv/bin/pip install -e . --quiet

# Create launcher script
cat > amisafe-run.sh << 'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
exec "$DIR/.venv/bin/amisafe" "$@"
EOF
chmod +x amisafe-run.sh

# Download full 2026 CVE database from NVD (CRITICAL + HIGH, ~8K-20K CVEs)
echo ""
echo "Downloading 2026 CVE database from NIST NVD (~2 minutes)..."
echo "This downloads all CRITICAL CVEs from 2026 and saves them locally."
echo "The tool works offline after this step."
echo ""

if [[ -n "$NVD_API_KEY" ]]; then
    .venv/bin/python sync.py --api-key "$NVD_API_KEY"
else
    .venv/bin/python sync.py --critical-only
fi

if [ $? -eq 0 ]; then
    echo ""
    echo "✓ CVE database ready."
else
    echo "⚠  NVD sync failed — tool will use curated 54-CVE database."
    echo "   Re-run anytime: .venv/bin/python sync.py"
fi

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Installation complete!                                  ║"
echo "║                                                          ║"
echo "║  Run:  ./amisafe-run.sh                               ║"
echo "║   or:  .venv/bin/amisafe                              ║"
echo "║                                                          ║"
echo "║  Refresh CVE DB:  .venv/bin/python sync.py               ║"
echo "║  Fast sync:       NVD_API_KEY=xxx bash install.sh        ║"
echo "╚══════════════════════════════════════════════════════════╝"
