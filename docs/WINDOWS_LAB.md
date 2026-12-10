# Running the experiment on Windows with real tools

This is the procedure from the proposal (Sections 7-8). `tsdetect` reads the outputs directly.

## 1. Evidence volume

1. Disk Management, *Action, Create VHD*: 1 GB, fixed size, `EVIDENCE_USB.vhd`. Initialise, create
   an NTFS volume labelled `EVIDENCE_USB`, and note its drive letter (E: below).
2. Enable the journal: `fsutil usn createjournal m=1000 a=100 E:`
3. Check: `fsutil usn queryjournal E:`

## 2. Scenario (record every action and its time in the ground-truth CSV)

Normal files: create and edit Word, Excel, text and image files over several days.
Edge cases: copy files from another drive, extract a ZIP, unpack a portable app, save an Office file
a few times (safe-save / tunnelling), `attrib +r E:\Documents\policy_acknowledgement.pdf`.

Forging (on 15 December, after copying the "stolen" files):

```powershell
# M1 PowerShell
$f = Get-Item 'E:\Design\product_x_spec.docx'
$f.CreationTime = '2025-08-20 11:00:00'; $f.LastWriteTime = '2025-08-20 11:00:00'; $f.LastAccessTime = '2025-08-20 11:00:00'
```

* **M2** NirSoft BulkFileChanger: *Change Time / Attributes*, tick Created, Modified, Accessed.
* **M3** nTimestomp: `nTimestomp_v1.2_x64.exe "E:\Design\tooling_notes.docx" "2025-10-02 11:22:33.1612273" ...`
  (one value each for M, A, C and B; see the tool's README for the order).
* **M4** SetMACE (administrator): `SetMace.exe E:\Finance\Q4_Salary_Sheet.xlsx -z "2025:09:03:10:12:44:608:6088" -x`
  (`-x` writes `$SI` and `$FN`; allow it in the antivirus for the test folder only).
* Move one M1, one M2 and one M3 file to another folder afterwards.

## 3. Acquisition

Detach the VHD. In FTK Imager: *Create Disk Image*, image file `EVIDENCE_USB.vhd`, format E01,
verify after creation, and save the MD5 / SHA-1 log. Add the E01 as evidence, then export
`[root]\$MFT` and `[root]\$Extend\$UsnJrnl` (`$J` stream) to the analysis folder.

## 4. Parsing and detection

```powershell
MFTECmd.exe -f C:\case\$MFT --csv C:\case\out --csvf MFT_Output.csv
MFTECmd.exe -f C:\case\$J   --csv C:\case\out --csvf J_Output.csv

# Either from the raw exports ...
python detect_timestomp.py analyze --mft C:\case\$MFT --usn C:\case\$J --ground-truth ground_truth.csv --tz +05:00 --out report
# ... or from MFTECmd's CSVs (the baseline then uses MFTECmd's own SI<FN and uSecZeros columns)
python detect_timestomp.py analyze --mft-csv C:\case\out\MFT_Output.csv --j-csv C:\case\out\J_Output.csv --ground-truth ground_truth.csv --tz +05:00 --out report
```

A raw image of the volume (`.dd`, `.img`, or a `.vhd` converted with `qemu-img convert -O raw`) can be
given with `--image`; add `--offset <bytes>` when the image contains a partition table (offset of the
NTFS partition, usually 65536 or 1048576 for a VHD).

## 5. Verification

Open `MFT_Output.csv` and `J_Output.csv` in Timeline Explorer, filter by entry number, and confirm
the findings of `report.html`. Load the E01 in Autopsy for independent screenshots.
