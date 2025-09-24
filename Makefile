# Makefile for installing PDF tools

.PHONY: install-pdf-tools install-poppler install-pdfkit install-all deploy

# Install poppler-utils (includes pdftotext, pdfinfo, etc.)
install-poppler:
	@echo "Installing poppler-utils..."
	@if command -v brew >/dev/null 2>&1; then \
		brew install poppler; \
	elif command -v apt-get >/dev/null 2>&1; then \
		sudo apt-get update && sudo apt-get install -y poppler-utils; \
	elif command -v yum >/dev/null 2>&1; then \
		sudo yum install -y poppler-utils; \
	else \
		echo "Package manager not found. Please install poppler manually."; \
		exit 1; \
	fi

# Install Python PDF libraries
install-pdfkit:
	@echo "Installing Python PDF libraries..."
	pip install pdfkit PyPDF2 pdfplumber

# Install all PDF tools
install-all: install-poppler install-pdfkit
	@echo "All PDF tools installed successfully!"

# Default target
install-pdf-tools: install-all

# Download FIX sample capture
download-fix-pcap:
	@echo "Downloading FIX protocol sample capture..."
	curl -o fix_sample.pcap "https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/fix.pcap"
	@echo "Downloaded fix_sample.pcap"

# Deploy target for git operations
deploy:
	git add -A && git commit -m "Auto-commit from make deploy 🤖" && git push