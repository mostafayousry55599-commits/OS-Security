#include "detector.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>

/* Function 1: Calculate Shannon Entropy */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    /* Count frequency of each byte */
    for (size_t i = 0; i < len; i++) {
        freq[buf[i]]++;
    }

    double entropy = 0.0;

    /* Calculate Shannon Entropy */
    for (size_t i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)len;

            entropy -= p * log2(p);
        }
    }

    return entropy;
}


/* Function 2: Check if a file looks encrypted */

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    /* Check file without following symlinks */
    if (lstat(path, &st) != 0)
        return -1;

    /* Reject symlinks and non-regular files */
    if (!S_ISREG(st.st_mode))
        return -1;

    /* Open file without following symlinks */
    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd == -1)
        return -1;

    struct stat fst;

    /* Verify opened file is regular and matches lstat */
    if (fstat(fd, &fst) != 0 ||
        !S_ISREG(fst.st_mode) ||
        fst.st_dev != st.st_dev ||
        fst.st_ino != st.st_ino) {
        close(fd);
        return -1;
    }

    /* Read first 1 MiB */
    size_t max_size = 1024 * 1024;

    uint8_t *buffer = malloc(max_size);

    if (buffer == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < max_size) {
        ssize_t n = read(fd, buffer + total, max_size - total);

        if (n < 0) {
            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    /* Empty file */
    if (total == 0) {
        free(buffer);
        return 0;
    }

    /* Calculate entropy */
    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    /* Compare entropy with threshold */
    if (entropy >= threshold)
        return 1;

    return 0;
}


/* Function 3: Scan a directory */

size_t scan_dir(const char *dir,
                double threshold,
                char **flagged,
                size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);

    if (d == NULL)
        return 0;

    size_t count = 0;

    struct dirent *entry;

    while ((entry = readdir(d)) != NULL && count < max) {

        /* Skip current and parent directories */
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        /* Construct full path */
        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);

        int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

        size_t path_len = dir_len + name_len + need_slash + 1;

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            continue;

        snprintf(full_path, path_len, "%s%s%s",
                 dir,
                 need_slash ? "/" : "",
                 entry->d_name);

        struct stat st;

        /* Do not follow symlinks */
        if (lstat(full_path, &st) != 0 ||
            !S_ISREG(st.st_mode)) {
            free(full_path);
            continue;
        }

        /* Check if file looks encrypted */
        int result = looks_encrypted(full_path, threshold);

        if (result == 1) {
            flagged[count] = full_path;
            count++;
        } else {
            free(full_path);
        }
    }

    closedir(d);

    return count;
}