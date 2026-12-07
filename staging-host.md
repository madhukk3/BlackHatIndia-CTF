# Staging Host — Write-up

- **Flag:** BlackHatIndia{0rph4n3d_fr4m3s_st1ll_t4lk_3e2f7c8e}
- **Category:** Forensics (SQLite write-ahead log / orphaned frame recovery)
- **Target:** https://l-79619e644d2b4dda-8080.cb917a97.tb7.in

## 1. Recon

The evidence portal offers two downloads and one format hint:

- data.db — SQLite 3 database, 8192 bytes (two 4096-byte pages).
- data.db-wal — write-ahead log, version 3007000, 16512 bytes.
- WAL format: a 32-byte header followed by frames of 24 bytes plus one page.

Opening the database and WAL normally shows three rows: the HELIOS codename, an agent contact, and a redacted dead drop. The log is larger than those rows account for, so count its frames first:

~~~text
(16512 - 32) / (24 + 4096) = 4 frames
~~~

Three rows on one leaf page need one frame for the schema page and one for the data page. That leaves two extra frames.

## 2. Walk the frames by hand

Each frame header is 24 bytes: page number, commit size, salt-1, salt-2, checksum-1, and checksum-2. Parsing all four frames gives:

| Frame | Page | Commit | Salts | Checksum chain |
|---:|---:|---:|---|---|
| 0 | 1 | 0 | 13b424ea a9985cde | valid |
| 1 | 2 | 2 | 13b424ea a9985cde | valid |
| 2 | 2 | 2 | 13b424ea a9985cde | valid |
| 3 | 2 | 2 | 13b424eb 7735e231 | valid |

The WAL header salts are 13b424ea a9985cde. Frames 0–2 match. Frame 3 has different salts, so SQLite stops replaying at frame 2 and treats the remaining frame as leftover data from another log generation. Its checksum still continues the chain correctly; the salt mismatch alone makes it invisible to SQLite.

Page 2 therefore exists in three versions:

- **Frame 1:** empty leaf page, 0 cells.
- **Frame 2:** 3 cells — the rows everyone sees.
- **Frame 3:** 4 cells — the same three rows plus one more.

## 3. The fourth row

Decode the cells in frame 3's page. It is a leaf table B-tree; cell pointers begin at offset 8, and each cell contains a payload-length varint, rowid varint, and record.

| Rowid | Column 2 | Column 3 | Column 4 | Column 5 |
|---:|---|---|---|---|
| 1 | BLOB, 31 bytes | TOP_SECRET | 2026-11-29 11:50:39 | BLOB, 31 bytes |
| 2 | Operation Sunrise codename: HELIOS | CONFIDENTIAL | same | NULL |
| 3 | Agent contact: xerops@void.local | RESTRICTED | same | NULL |
| 4 | Dead drop coordinates: [REDACTED] | SECRET | same | NULL |

Row 1 is the only one with BLOBs, and the only one using the fifth column:

- **Column 2:** da0830ca4cf62cccc9ac28c8c94e4f32358e2ecc8931c9373533b6ad006727
- **Column 5:** 788b0a7449ce48f14b4c362a3033892bc92e2f31c92fc98e4e4a4f48050f13

## 4. Decode the two blobs

Neither blob decodes alone. XORing the two, single-byte XOR, additive shifts, and repeating-key XOR with challenge keywords such as xerops and HELIOS all produce noise.

The clue is the first byte of each blob: column 5 starts with 78, while column 2 starts with da. Together, 78 da is the zlib header for maximum compression. The stream was split into alternating bytes across the two columns.

Interleave column 5 first, then column 2:

~~~text
78da8b080a3074ca494ccef6482cf1cc4bc94cac36282ac830c9334e894f2b32
c9352e8e2f2e31ccc9892f31c9c98e374e354a334fb648ad05000f671327
~~~

Inflating the result gives:

~~~text
XRP1BlackHatIndia{0rph4n3d_fr4m3s_st1ll_t4lk_3e2f7c8e}
~~~

XRP1 is a four-byte marker; the flag follows it.

## 5. Root cause and takeaway

| Weakness | Lesson |
|---|---|
| A WAL file is not truncated when its valid content ends. Frames after the last frame with matching salts stay on disk until overwritten. | Do not judge a -wal file only by what sqlite3 shows. Compute the frame count from the file size and parse every frame. |
| SQLite replay requires salts to match the header and checksums to chain. This determines what is visible, not what remains on disk. | Compare every frame's salts against the header; a mismatch marks data the engine ignores but the file still holds. |
| Splitting a compressed stream across two columns hides the magic bytes from strings and from each column in isolation. | When two equal-length blobs sit in one record, try interleaving before trying cryptography. |

**Chain:** file size implies 4 frames → frame 3 has foreign salts, so SQLite skips it → its copy of page 2 holds a fourth TOP_SECRET row → two 31-byte blobs interleave into a 78 da zlib stream → inflate → flag.
