/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _RUSTIC_DIRENT_H
#define _RUSTIC_DIRENT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DT_UNKNOWN 0
#define DT_DIR 4
#define DT_REG 8

struct dirent {
    uint64_t d_ino;
    uint8_t d_type;
    char d_name[128];
};

typedef struct rustic_dir_opaque DIR;

DIR *opendir(const char *path);
const struct dirent *readdir(DIR *dir);
int closedir(DIR *dir);

#ifdef __cplusplus
}
#endif

#endif
