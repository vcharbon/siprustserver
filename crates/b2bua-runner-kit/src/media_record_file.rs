//! The JSON-lines file of media records a runner composes from env
//! (`B2BUA_MEDIA_RECORD_FILE`), on the model of the CDR file sink:
//! [`FileMediaRecordWriter`] appends each [`MediaRecord`] the worker hands it
//! as one line of JSON, in one `write_all` on a file opened for appending, so
//! a reader of a file several runs appended to reads whole lines. A record
//! the file refuses is refused to the worker, which counts it
//! (`RelayCounts::records_dropped_refused`). The worker writes the file off
//! the call's path, through a bounded buffer (`MediaRelay::with_records`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{MediaRecord, MediaRecordSink, RecordRefused};

use crate::env_read::stated;
use crate::{RunnerBase, CDR_FILE_VARIABLE};

/// The variable naming the file the media records are appended to.
pub const MEDIA_RECORD_FILE_VARIABLE: &str = "B2BUA_MEDIA_RECORD_FILE";

/// A media record sink appending each record to a file as one line.
pub struct FileMediaRecordWriter {
    file: File,
    path: PathBuf,
}

impl FileMediaRecordWriter {
    /// The sink appending to `path`, created where absent; `Err` where the
    /// file cannot be opened.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file, path: path.to_path_buf() })
    }

    /// The file it appends to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The file sink `B2BUA_MEDIA_RECORD_FILE` selects as `lookup` states it;
/// `None` where it is unset or blank. `Err` names the variable where the
/// file cannot be opened, and both variables where it is the file
/// `B2BUA_CDR_FILE` names.
pub fn file_media_record_writer_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<FileMediaRecordWriter>, String> {
    let Some(file) = stated(lookup(MEDIA_RECORD_FILE_VARIABLE)) else { return Ok(None) };
    let path = PathBuf::from(file);
    if let Some(cdrs) = stated(lookup(CDR_FILE_VARIABLE)) {
        if same_file(&path, Path::new(&cdrs)) {
            return Err(format!(
                "{MEDIA_RECORD_FILE_VARIABLE} and {CDR_FILE_VARIABLE} name one file, {}: each \
                 sink appends to a file of its own",
                path.display()
            ));
        }
    }
    let writer = FileMediaRecordWriter::open(&path)
        .map_err(|e| format!("{MEDIA_RECORD_FILE_VARIABLE}={}: {e}", path.display()))?;
    Ok(Some(writer))
}

/// Whether `a` and `b` name one file: the same path, or, where both
/// resolve, the same resolved path.
fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

impl RunnerBase {
    /// The media record sink the env selects
    /// ([`file_media_record_writer_from_lookup`]); `None` when it selects
    /// none. `Err` is the boot refusal of a file that cannot be opened.
    pub fn media_record_sink_from_env(&self) -> Result<Option<Arc<FileMediaRecordWriter>>, String> {
        let writer = file_media_record_writer_from_lookup(|k| std::env::var(k).ok())
            .map_err(|e| format!("invalid B2BUA config: {e}"))?;
        Ok(writer.map(Arc::new))
    }
}

#[async_trait]
impl MediaRecordSink for FileMediaRecordWriter {
    async fn write(&self, record: &MediaRecord) -> Result<(), RecordRefused> {
        let mut line = serde_json::to_vec(record).map_err(|e| RecordRefused(e.to_string()))?;
        line.push(b'\n');
        (&self.file)
            .write_all(&line)
            .map_err(|e| RecordRefused(format!("{}: {e}", self.path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use b2bua::anchor::{SessionEnd, SideMedia, SideRecord, SideReport, Tally};

    /// A directory of its own under the system's temporary one, emptied first.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("media-record-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn record(incarnation: &str, end: SessionEnd) -> MediaRecord {
        let report = SideReport {
            received: Tally { packets: 200, bytes: 34_400 },
            sent: Tally { packets: 198, bytes: 34_056 },
            ..SideReport::default()
        };
        MediaRecord {
            incarnation: incarnation.into(),
            pair: "pair-a".into(),
            at: 1_000,
            end,
            answered_at: None,
            caller: Some(SideRecord { report, media: SideMedia::default() }),
            callee: None,
        }
    }

    /// Each record is appended after what the file held, one JSON line each,
    /// in the order written.
    #[tokio::test]
    async fn the_file_appends_each_record_as_one_line_after_what_it_held() {
        let file = scratch("appends").join("media.jsonl");
        std::fs::write(&file, "{\"earlier\":true}\n").expect("seed");
        let lookup =
            |k: &str| (k == MEDIA_RECORD_FILE_VARIABLE).then(|| file.display().to_string());
        let writer =
            file_media_record_writer_from_lookup(lookup).expect("opens").expect("selected");
        let records = [
            record("w0|a@h|t#k1", SessionEnd::Released),
            record("w0|b@h|t#k2", SessionEnd::GivenUp),
        ];
        for record in &records {
            writer.write(record).await.expect("written");
        }
        let mut expected = String::from("{\"earlier\":true}\n");
        for record in &records {
            expected.push_str(&serde_json::to_string(record).expect("encodes"));
            expected.push('\n');
        }
        assert_eq!(std::fs::read_to_string(&file).expect("read"), expected);
    }

    /// Unset or blank, no file is selected.
    #[test]
    fn no_file_is_selected_where_the_variable_is_unset_or_blank() {
        assert!(file_media_record_writer_from_lookup(|_| None).expect("ok").is_none());
        let blank = |_: &str| Some("  ".to_string());
        assert!(file_media_record_writer_from_lookup(blank).expect("ok").is_none());
    }

    /// A file that cannot be opened refuses the boot naming the variable.
    #[test]
    fn a_file_that_cannot_be_opened_is_refused_naming_the_variable() {
        let file = scratch("unopenable").join("missing-dir").join("media.jsonl");
        let lookup =
            |k: &str| (k == MEDIA_RECORD_FILE_VARIABLE).then(|| file.display().to_string());
        let refused = file_media_record_writer_from_lookup(lookup).err().expect("refused");
        let named = format!("{MEDIA_RECORD_FILE_VARIABLE}={}", file.display());
        assert!(refused.starts_with(&named), "{refused}");
    }

    /// The file the CDR file variable names is refused, naming both
    /// variables: two sinks never append to one file.
    #[test]
    fn the_cdr_file_is_refused_as_the_media_record_file() {
        let file = scratch("shared").join("records.jsonl");
        let named = file.display().to_string();
        let lookup = |k: &str| {
            (k == MEDIA_RECORD_FILE_VARIABLE || k == crate::CDR_FILE_VARIABLE)
                .then(|| named.clone())
        };
        let refused = file_media_record_writer_from_lookup(lookup).err().expect("refused");
        let both = format!("{MEDIA_RECORD_FILE_VARIABLE} and {}", crate::CDR_FILE_VARIABLE);
        assert!(refused.starts_with(&both), "{refused}");
        assert!(!file.exists(), "the file is not opened");
    }

    /// A record the file refuses is refused to the worker, naming the file.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_record_the_file_refuses_is_refused_naming_the_file() {
        let writer = FileMediaRecordWriter::open(Path::new("/dev/full")).expect("opens");
        let refused = writer.write(&record("w0|a@h|t#k1", SessionEnd::NotHeld)).await.err();
        let refused = refused.expect("refused").0;
        assert!(refused.starts_with("/dev/full: "), "{refused}");
    }
}
