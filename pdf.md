# PDF processing tools

Here are several effective command-line tools for converting large PDFs to text:

## pdftotext (Recommended)
The most reliable option, part of the `poppler-utils` package:

```bash
# Basic conversion
pdftotext document.pdf output.txt

# Preserve layout formatting
pdftotext -layout document.pdf output.txt

# Extract specific page range
pdftotext -f 10 -l 50 document.pdf output.txt

# Send to stdout (useful for piping)
pdftotext document.pdf -
```

Install on Ubuntu/Debian: `sudo apt install poppler-utils`
Install on macOS: `brew install poppler`

## pdfplumber (Python)
Great for structured data and complex layouts:

```bash
# Install
pip install pdfplumber

# Convert entire PDF
python -c "import pdfplumber; pdf=pdfplumber.open('document.pdf'); print('\n'.join([page.extract_text() for page in pdf.pages]))" > output.txt
```

## pdf2txt.py (pdfminer)
Good for handling complex PDFs:

```bash
# Install
pip install pdfminer.six

# Convert with layout preservation
pdf2txt.py -o output.txt -t text -A document.pdf
```

## For Image-Based PDFs (OCR)
If your PDF contains scanned images:

```bash
# Using tesseract with imagemagick
convert -density 300 document.pdf -depth 8 -strip -background white -alpha off temp.tiff
tesseract temp.tiff output -l eng
```

## Tips for Large Files
- **Memory**: `pdftotext` is generally most memory-efficient
- **Processing**: Consider splitting large PDFs first: `pdftk input.pdf burst`
- **Parallel processing**: Process page ranges in parallel if needed
- **Quality check**: Always verify output quality, especially with complex layouts

`pdftotext` is usually your best bet for large files due to its speed and low memory usage.