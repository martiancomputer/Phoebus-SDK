/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "rpk.h"
#include "progress.h"
#include <archive.h>
#include <archive_entry.h>
#include <zstd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct reader {
    int fd;
    ZSTD_DCtx *decoder;
    ZSTD_inBuffer input;
    unsigned char compressed[32768], plain[32768];
    uint64_t compressed_bytes, expanded_bytes;
    size_t last_plain_size;
    bool finished;
    struct rpk_progress *progress;
};

static la_ssize_t read_block(struct archive *archive, void *opaque,
                             const void **buffer)
{
    struct reader *r = opaque;
    if (r->finished)
        return 0;
    ZSTD_outBuffer output = {r->plain, sizeof(r->plain), 0};
    while (!output.pos) {
        if (r->input.pos == r->input.size) {
            ssize_t n;
            do { n = read(r->fd, r->compressed, sizeof(r->compressed)); }
            while (n < 0 && errno == EINTR);
            if (n <= 0) {
                archive_set_error(archive, EINVAL, "truncated compressed frame");
                return -1;
            }
            r->compressed_bytes += (uint64_t)n;
            if (r->compressed_bytes > RPK_MAX_ARCHIVE_BYTES) {
                archive_set_error(archive, EFBIG, "compressed size limit");
                return -1;
            }
            if (r->progress) rpk_progress_update(r->progress, r->compressed_bytes, 0);
            r->input = (ZSTD_inBuffer){r->compressed, (size_t)n, 0};
        }
        size_t result = ZSTD_decompressStream(r->decoder, &output, &r->input);
        if (ZSTD_isError(result)) {
            archive_set_error(archive, EINVAL, "invalid frame or excessive Zstd window");
            return -1;
        }
        if (!result) {
            unsigned char extra;
            ssize_t n;
            do { n = read(r->fd, &extra, 1); } while (n < 0 && errno == EINTR);
            if (r->input.pos != r->input.size || n != 0) {
                archive_set_error(archive, EINVAL, "trailing compressed data");
                return -1;
            }
            r->finished = true;
            break;
        }
    }
    r->last_plain_size = output.pos;
    r->expanded_bytes += output.pos;
    if (r->expanded_bytes > RPK_MAX_EXPANDED_BYTES) {
        archive_set_error(archive, EFBIG, "expanded size limit");
        return -1;
    }
    *buffer = r->plain;
    return (la_ssize_t)output.pos;
}

static bool safe_path(const char *path)
{
    if (!path || !*path || *path == '/' || strlen(path) >= RPK_MAX_PATH)
        return false;
    const char *part = path;
    for (const unsigned char *p = (const unsigned char *)path; ; p++) {
        if (*p && (*p < 32 || *p == 127 || *p == '\\'))
            return false;
        if (!*p || *p == '/') {
            size_t length = (const char *)p - part;
            if (!length || (length == 1 && part[0] == '.') ||
                (length == 2 && part[0] == '.' && part[1] == '.'))
                return false;
            if (!*p)
                return true;
            part = (const char *)p + 1;
        }
    }
}

static bool safe_link(const char *name, const char *target)
{
    if (!target || !*target || *target == '/' || strlen(target) >= RPK_MAX_PATH)
        return false;
    for (const unsigned char *p=(const unsigned char *)target;*p;p++)
        if (*p<32 || *p==127 || *p=='\\') return false;
    const char *slash=strrchr(name,'/');
    if (!slash) return false;
    char joined[2*RPK_MAX_PATH], *parts[RPK_MAX_PATH], *save;
    int length=snprintf(joined,sizeof joined,"%.*s/%s",(int)(slash-name),name,target);
    if(length<0 || (size_t)length>=sizeof joined) return false;
    unsigned depth=0;
    for(char *part=strtok_r(joined,"/",&save);part;part=strtok_r(NULL,"/",&save)) {
        if(!strcmp(part,"."))continue;
        if(!strcmp(part,"..")){if(!depth)return false;depth--;continue;}
        if(depth==RPK_MAX_PATH)return false;
        parts[depth++]=part;
    }
    return depth>2 && !strcmp(parts[0],"usr") && !strcmp(parts[1],"local");
}

static unsigned metadata_kind(const char *path)
{
    if (!strcmp(path, ".PKGINFO")) return 1;
    if (!strcmp(path, ".MTREE")) return 2;
    if (!strcmp(path, ".BUILDINFO")) return 4;
    return 0;
}

static int destination_entry(int root, const char *name, mode_t type,
                             mode_t mode, const char *link)
{
    char path[RPK_MAX_PATH];
    strcpy(path, name);
    int directory = dup(root);
    if (directory < 0) return -1;
    char *part = path, *slash;
    while ((slash = strchr(part, '/'))) {
        *slash = 0;
        int created = mkdirat(directory, part, 0700);
        if (created && errno != EEXIST) { close(directory); return -1; }
        int next = openat(directory, part, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(directory);
        if (next < 0) return -1;
        /* A restrictive caller umask must not remove package access. Existing
         * parents may have an explicit private mode from an earlier entry. */
        if (!created && fchmod(next, 0755)) { close(next); return -1; }
        directory = next;
        part = slash + 1;
    }
    int result = -1;
    if (type == AE_IFDIR) {
        if (!mkdirat(directory, part, 0700) || errno == EEXIST) {
            int fd = openat(directory, part, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (fd >= 0) {
                if (!fchmod(fd, mode & 0777)) result = -2;
                close(fd);
            }
        }
    } else if (type == AE_IFLNK) {
        if (!symlinkat(link, directory, part)) result = -2;
    } else {
        result = openat(directory, part, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                        0600);
        if (result >= 0 && fchmod(result, mode & 0777)) {
            close(result);
            result = -1;
        }
    }
    close(directory);
    return result;
}

static int process_archive(const char *path, const char *destination,
 struct rpk_archive_summary *summary,
                      char *error, unsigned error_size)
{
    int result = -1, root = -1, output_fd = -1;
    bool directories[RPK_MAX_FILES] = {false};
    struct reader reader = {.fd = -1};
    struct rpk_progress progress;
    struct archive *archive = NULL;
    char (*names)[RPK_MAX_PATH] = calloc(RPK_MAX_FILES, RPK_MAX_PATH);
    const char *failure = "archive allocation failed";
    memset(summary, 0, sizeof(*summary));
    if (!names) goto out;
    if (destination) {
        root = open(destination, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (root < 0) { failure = "invalid extraction directory"; goto out; }
    }
    reader.fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (reader.fd < 0) { failure = "cannot open regular package file"; goto out; }
    struct stat st;
    if (fstat(reader.fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > RPK_MAX_ARCHIVE_BYTES) {
        failure = "invalid package file or compressed size limit";
        goto out;
    }
    if (destination) {
        rpk_progress_start(&progress, "Extract package", (uint64_t)st.st_size);
        reader.progress = &progress;
    }
    reader.decoder = ZSTD_createDCtx();
    archive = archive_read_new();
    if (!reader.decoder || !archive) goto out;
    if (ZSTD_isError(ZSTD_DCtx_setParameter(reader.decoder,
                       ZSTD_d_windowLogMax, RPK_ZSTD_WINDOW_LOG))) goto out;
    if (archive_read_support_filter_none(archive) != ARCHIVE_OK ||
        archive_read_support_format_tar(archive) != ARCHIVE_OK ||
        archive_read_open(archive, &reader, NULL, read_block, NULL) != ARCHIVE_OK) {
        failure = archive_error_string(archive);
        if (!failure) failure = "invalid compressed tar package";
        goto out;
    }
    struct archive_entry *entry;
    int status;
    while ((status = archive_read_next_header(archive, &entry)) == ARCHIVE_OK) {
        const char *raw = archive_entry_pathname(entry);
        char name[RPK_MAX_PATH];
        if (!raw || strlen(raw) >= sizeof(name)) {
            failure = "package path limit"; goto out;
        }
        strcpy(name, raw);
        size_t length = strlen(name);
        if (length && name[length - 1] == '/' &&
            archive_entry_filetype(entry) == AE_IFDIR) name[length - 1] = 0;
        if (!safe_path(name) || summary->files == RPK_MAX_FILES) {
            failure = "unsafe path or file count limit"; goto out;
        }
        mode_t type = archive_entry_filetype(entry);
        for (unsigned i = 0; i < summary->files; i++) {
            if (!strcmp(names[i], name)) {
                failure = "duplicate archive path"; goto out;
            }
            size_t previous_length = strlen(names[i]);
            size_t current_length = strlen(name);
            if ((!directories[i] && !strncmp(name, names[i], previous_length) &&
                 name[previous_length] == '/') ||
                (type != AE_IFDIR && !strncmp(names[i], name, current_length) &&
                 names[i][current_length] == '/')) {
                failure = "non-directory archive ancestor"; goto out;
            }
        }
        directories[summary->files] = type == AE_IFDIR;
        strcpy(names[summary->files++], name);
        unsigned meta = metadata_kind(name);
        bool payload = !strncmp(name, "usr/local/", 10);
        bool parent = !strcmp(name, "usr") || !strcmp(name, "usr/local");
        if ((!meta && !payload && !(parent && type == AE_IFDIR)) ||
            (archive_entry_mode(entry) & 07000) ||
            archive_entry_uid(entry) != 0 || archive_entry_gid(entry) != 0 ||
            archive_entry_hardlink(entry) || archive_entry_sparse_count(entry) ||
            archive_entry_xattr_count(entry) ||
            (type != AE_IFREG && type != AE_IFDIR && type != AE_IFLNK)) {
            failure = "unsupported path, type, ownership, mode or sparse entry"; goto out;
        }
        if (meta && type != AE_IFREG) {
            failure = "metadata must be a regular file"; goto out;
        }
        if (type == AE_IFLNK && !safe_link(name, archive_entry_symlink(entry))) {
            failure = "unsafe symbolic link"; goto out;
        }
        int64_t size = archive_entry_size(entry);
        if (size < 0 || (uint64_t)size > RPK_MAX_EXPANDED_BYTES ||
            (meta && (uint64_t)size > RPK_MAX_METADATA)) {
            failure = "entry size limit"; goto out;
        }
        if (type != AE_IFREG && size) {
            failure = "non-regular entry contains data"; goto out;
        }
        if (root >= 0) {
            output_fd = destination_entry(root, name, type, archive_entry_mode(entry),
                                          archive_entry_symlink(entry));
            if (output_fd == -1) { failure = "safe extraction failed"; goto out; }
        }
        summary->metadata |= meta;
        if (!meta) summary->payload_bytes += (uint64_t)size;
        unsigned char buffer[32768];
        uint64_t actual = 0;
        la_ssize_t n;
        while ((n = archive_read_data(archive, buffer, sizeof(buffer))) > 0) {
            if (output_fd >= 0) {
                size_t offset = 0;
                while (offset < (size_t)n) {
                    ssize_t written = write(output_fd, buffer + offset, (size_t)n - offset);
                    if (written < 0 && errno == EINTR) continue;
                    if (written <= 0) { failure = "package write failed"; goto out; }
                    offset += (size_t)written;
                }
            }
            actual += (uint64_t)n;
            if (actual > (uint64_t)size) {
                failure = "entry exceeds declared size"; goto out;
            }
        }
        if (output_fd >= 0) {
            if (fsync(output_fd)) { failure = "package sync failed"; goto out; }
            int fd = output_fd;
            output_fd = -1;
            if (close(fd)) { failure = "package close failed"; goto out; }
        }
        if (n < 0 || actual != (uint64_t)size) {
            failure = "truncated archive entry"; goto out;
        }
    }
    if (status != ARCHIVE_EOF || (summary->metadata & 3) != 3) {
        failure = "invalid archive or missing PKGINFO/MTREE"; goto out;
    }
    int64_t consumed = archive_filter_bytes(archive, 0);
    uint64_t last_start = reader.expanded_bytes - reader.last_plain_size;
    if (consumed < 0 || (uint64_t)consumed < last_start ||
        (uint64_t)consumed > reader.expanded_bytes) {
        failure = "invalid tar consumption boundary"; goto out;
    }
    for (uint64_t i = (uint64_t)consumed - last_start;
         i < reader.last_plain_size; i++) {
        if (reader.plain[i]) { failure = "trailing archive content"; goto out; }
    }
    /* Finish the frame, including its checksum. Only tar padding may remain. */
    while (!reader.finished) {
        const void *buffer;
        la_ssize_t n = read_block(archive, &reader, &buffer);
        if (n < 0) { failure = "invalid compressed trailer"; goto out; }
        for (la_ssize_t i = 0; i < n; i++) {
            if (((const unsigned char *)buffer)[i]) {
                failure = "trailing archive content"; goto out;
            }
        }
    }
    summary->expanded_bytes = reader.expanded_bytes;
    if (reader.progress) rpk_progress_update(reader.progress, reader.compressed_bytes, 1);
    result = 0;
out:
    if (output_fd >= 0) close(output_fd);
    if (root >= 0) close(root);
    if (result && error_size) snprintf(error, error_size, "%s", failure);
    if (archive) archive_read_free(archive);
    ZSTD_freeDCtx(reader.decoder);
    if (reader.fd >= 0) close(reader.fd);
    free(names);
    return result;
}

int rpk_check_archive(const char *path, struct rpk_archive_summary *summary,
                      char *error, unsigned error_size)
{
    return process_archive(path, NULL, summary, error, error_size);
}
int rpk_extract_archive(const char *path, const char *destination,
                        struct rpk_archive_summary *summary, char *error, unsigned error_size)
{
    return process_archive(path, destination, summary, error, error_size);
}
