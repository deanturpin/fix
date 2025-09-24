#!/bin/bash

# Convert PDFs in docs/ to text files

DOCS_DIR="docs"

# Find all PDF files in docs directory
for pdf_file in "$DOCS_DIR"/*.pdf; do
    if [ -f "$pdf_file" ]; then
        # Get the base filename without extension
        base_name=$(basename "$pdf_file" .pdf)
        txt_file="$DOCS_DIR/${base_name}.txt"

        # Convert PDF to text
        echo "Converting $pdf_file to text..."
        pdftotext "$pdf_file" "$txt_file"

        # Check if conversion was successful
        if [ $? -eq 0 ]; then
            echo "✓ Successfully converted to $txt_file"

            # Show file size
            file_size=$(wc -c < "$txt_file")
            echo "  File size: $file_size bytes"
        else
            echo "✗ Failed to convert $pdf_file"
        fi
    fi
done

echo ""
echo "Conversion complete. Text files are in $DOCS_DIR/"
ls -lh "$DOCS_DIR"/*.txt 2>/dev/null