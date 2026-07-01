// Licensed to Elasticsearch B.V. under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. Elasticsearch B.V. licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "common.h"

int main(int argc, char *argv[])
{
    int fd, err = 0;
    char pid_info[8192];
    if (argc != 2) {
        fprintf(stderr, "usage: ./chroot <root>");
        return 1;
    }

    CHECK(chroot(argv[1]), -1);
    CHECK(chdir("/"), -1);

    CHECK(fd = open("/non-executable", O_CREAT | O_WRONLY, S_IWUSR | S_IRUSR), -1);
    CHECK(close(fd), -1);

    if (chmod("/non-executable", S_IXUSR) == -1)
        err = errno;

    gen_pid_info_json(pid_info, sizeof(pid_info));
    printf("{ \"pids\": %s, \"err\": %d }\n", pid_info, err);
    return 0;
}
