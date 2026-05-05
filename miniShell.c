/*
 * miniShell.c - A minimal Linux shell with dangerous-command blocking
 *
 * Usage: ./miniShell <danger_commands_file> <time_log_file>
 *
 * Features:
 *   - Executes arbitrary shell commands via fork/execvp
 *   - Blocks or warns about commands listed in a "dangerous commands" file
 *   - Supports a single pipe ( cmd1 | cmd2 )
 *   - Tracks execution time statistics (last / avg / min / max)
 *   - Appends each successful command's runtime to a log file
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/time.h>

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */
#define MAX_DANGER_CMDS 100
#define MAX_CMD_LEN     1024
#define MAX_ARGS        7        /* commands with more than 7 args are rejected */

/* ------------------------------------------------------------------ */
/* Globals                                                              */
/* ------------------------------------------------------------------ */
static char *blocked_commands[MAX_DANGER_CMDS + 1];

static int    blocked_count       = 0;   /* exact matches blocked          */
static int    similar_count       = 0;   /* near-matches warned about      */
static double total_time          = 0.0;
static double avg_time            = 0.0;
static double max_time            = 0.0;
static double min_time            = 0.0;
static int    successful_cmd_count = 0;

/* ------------------------------------------------------------------ */
/* Free a NULL-terminated argv array produced by split_command_to_words */
/* ------------------------------------------------------------------ */
static void free_argv(char **argv)
{
    if (!argv) return;
    for (int i = 0; argv[i]; i++)
        free(argv[i]);
    free(argv);
}

/* ------------------------------------------------------------------ */
/* Split a string into a heap-allocated, NULL-terminated argv array.   *
 * Returns NULL and prints an error on:                                *
 *   ERR_SPACE – two or more consecutive spaces                        *
 *   ERR_ARGS  – more than MAX_ARGS tokens                             */
/* ------------------------------------------------------------------ */
static char **split_command_to_words(const char *input)
{
    /* ---- Validate spacing and count words ---- */
    int word_count = 0, in_word = 0;
    for (int i = 0; input[i] != '\0'; i++) {
        if (isspace((unsigned char)input[i])) {
            /* Two consecutive spaces → error */
            if (i > 0 && isspace((unsigned char)input[i - 1])) {
                printf("ERR_SPACE\n");
                return NULL;
            }
            in_word = 0;
        } else {
            if (!in_word) { in_word = 1; word_count++; }
        }
    }

    if (word_count > MAX_ARGS) {
        printf("ERR_ARGS\n");
        return NULL;
    }

    /* ---- Allocate and fill argv ---- */
    char **m_argv = calloc((size_t)(word_count + 1), sizeof(char *));
    if (!m_argv) { perror("calloc"); exit(EXIT_FAILURE); }

    int j = 0;
    const char *p = input;
    while (*p) {
        /* Skip leading spaces */
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;

        /* Find end of word */
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);

        m_argv[j] = malloc(len + 1);
        if (!m_argv[j]) { perror("malloc"); exit(EXIT_FAILURE); }
        memcpy(m_argv[j], start, len);
        m_argv[j][len] = '\0';
        j++;
    }
    m_argv[j] = NULL;
    return m_argv;
}

/* ------------------------------------------------------------------ */
/* Load dangerous commands from a file into blocked_commands[].         */
/* ------------------------------------------------------------------ */
static void load_blocked_commands(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror("fopen"); exit(EXIT_FAILURE); }

    char line[MAX_CMD_LEN + 1];
    int  n = 0;
    while (n < MAX_DANGER_CMDS && fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '\0') continue;          /* skip blank lines */
        blocked_commands[n] = strdup(line);
        if (!blocked_commands[n]) { perror("strdup"); exit(EXIT_FAILURE); }
        n++;
    }
    blocked_commands[n] = NULL;
    fclose(f);
}

/* ------------------------------------------------------------------ */
/* Check user_argv against the blocked list.                           *
 * Returns:                                                            *
 *   0 – safe                                                          *
 *   1 – similar to a dangerous command (warning printed)             *
 *   2 – exact match with a dangerous command (error printed)         */
/* ------------------------------------------------------------------ */
static int is_dangerous(char **user_argv)
{
    for (int i = 0; blocked_commands[i]; i++) {
        char **danger_argv = split_command_to_words(blocked_commands[i]);
        if (!danger_argv) continue;

        /* First token must match before we do anything else */
        if (strcmp(user_argv[0], danger_argv[0]) != 0) {
            free_argv(danger_argv);
            continue;
        }

        /* Count tokens in each argv */
        int u_len = 0, d_len = 0;
        while (user_argv[u_len])   u_len++;
        while (danger_argv[d_len]) d_len++;

        /* Check for exact match (same length + every token equal) */
        int exact = (u_len == d_len);
        for (int k = 0; k < d_len && exact; k++)
            if (strcmp(user_argv[k], danger_argv[k]) != 0)
                exact = 0;

        free_argv(danger_argv);

        if (exact) {
            blocked_count++;
            printf("ERR: Dangerous command detected (%s). Execution prevented.\n",
                   blocked_commands[i]);
            return 2;
        } else {
            similar_count++;
            printf("WARNING: Command similar to dangerous command (%s). "
                   "Proceed with caution.\n", blocked_commands[i]);
            return 1;  /* warn but still allow execution */
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Append "command : elapsed sec" to the time log file.                */
/* ------------------------------------------------------------------ */
static void time_print(const char *cmd, const char *log_path, double elapsed)
{
    FILE *f = fopen(log_path, "a");
    if (!f) { perror("fopen"); return; }
    fprintf(f, "%s : %.5f sec\n", cmd, elapsed);
    fclose(f);
}

/* ------------------------------------------------------------------ */
/* Execute a single pipe expression:  cmd1 | cmd2                      */
/* ------------------------------------------------------------------ */
static void pipe_function(const char *user_text)
{
    /* Locate the '|' separator */
    const char *pipe_pos = strchr(user_text, '|');
    if (!pipe_pos) return;

    /* Build left and right sub-strings */
    size_t left_len  = (size_t)(pipe_pos - user_text);
    size_t right_len = strlen(pipe_pos + 1);

    char *left  = malloc(left_len  + 1);
    char *right = malloc(right_len + 1);
    if (!left || !right) { perror("malloc"); exit(EXIT_FAILURE); }

    memcpy(left,  user_text,    left_len);  left[left_len]   = '\0';
    memcpy(right, pipe_pos + 1, right_len); right[right_len] = '\0';

    char **argv_left  = split_command_to_words(left);
    char **argv_right = split_command_to_words(right);

    free(left);
    free(right);

    if (!argv_left || !argv_right) {
        free_argv(argv_left);
        free_argv(argv_right);
        return;
    }

    int pipefd[2];
    if (pipe(pipefd) == -1) { perror("pipe"); exit(EXIT_FAILURE); }

    /* --- Left child: runs cmd1, writes to pipe --- */
    pid_t pid1 = fork();
    if (pid1 == -1) { perror("fork"); exit(EXIT_FAILURE); }
    if (pid1 == 0) {
        close(pipefd[0]);                         /* don't need read end */
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        execvp(argv_left[0], argv_left);
        perror("execvp");
        exit(127);
    }

    /* --- Right child: runs cmd2, reads from pipe --- */
    pid_t pid2 = fork();
    if (pid2 == -1) { perror("fork"); exit(EXIT_FAILURE); }
    if (pid2 == 0) {
        close(pipefd[1]);                         /* don't need write end */
        dup2(pipefd[0], STDIN_FILENO);
        close(pipefd[0]);
        execvp(argv_right[0], argv_right);
        perror("execvp");
        exit(127);
    }

    /*
     * Parent must close BOTH ends of the pipe.
     * If it keeps pipefd[1] open, the right child will never see EOF
     * and will block forever (deadlock).
     */
    close(pipefd[0]);
    close(pipefd[1]);

    waitpid(pid1, NULL, 0);
    waitpid(pid2, NULL, 0);

    free_argv(argv_left);
    free_argv(argv_right);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <danger_commands_file> <time_log_file>\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    load_blocked_commands(argv[1]);

    double last_time = 0.0;
    char   user_text[MAX_CMD_LEN + 1];

    while (1) {
        /* Print shell prompt with statistics */
        printf("#cmd:%d|#dangerous_cmd_blocked:%d|last_cmd_time:%.5f|"
               "avg_time:%.5f|min_time:%.5f|max_time:%.5f>> ",
               successful_cmd_count, blocked_count,
               last_time, avg_time, min_time, max_time);
        fflush(stdout);

        if (!fgets(user_text, sizeof(user_text), stdin)) break;
        user_text[strcspn(user_text, "\n")] = '\0';

        /* Skip empty lines */
        if (user_text[0] == '\0') continue;

        /* Exit the shell */
        if (strcmp(user_text, "done") == 0) {
            printf("block count: %d\nsimilar count: %d\n",
                   blocked_count, similar_count);
            break;
        }

        /* ---- Pipe command: hand off entirely, then restart loop ---- */
        if (strchr(user_text, '|')) {
            pipe_function(user_text);
            continue;          /* do NOT fall through to normal execution */
        }

        /* ---- Parse arguments ---- */
        char **m_argv = split_command_to_words(user_text);
        if (!m_argv) continue;

        /* ---- Dangerous-command check ---- */
        int danger = is_dangerous(m_argv);
        if (danger == 2) {                        /* exact match → block */
            free_argv(m_argv);
            continue;
        }
        /* danger == 1 means "similar" → warning already printed, still run */

        /* ---- Fork and execute ---- */
        struct timeval t_start, t_end;
        gettimeofday(&t_start, NULL);

        pid_t pid = fork();
        if (pid == -1) {
            perror("fork");
            free_argv(m_argv);
            continue;
        }

        if (pid == 0) {
            /* Child process */
            execvp(m_argv[0], m_argv);
            fprintf(stderr, "ERR: Command not found: %s\n", m_argv[0]);
            exit(127);
        }

        /* Parent: wait and collect statistics */
        int status;
        waitpid(pid, &status, 0);
        gettimeofday(&t_end, NULL);

        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            last_time  = (double)(t_end.tv_sec  - t_start.tv_sec)
                       + (double)(t_end.tv_usec - t_start.tv_usec) / 1e6;
            total_time += last_time;
            successful_cmd_count++;
            avg_time = total_time / successful_cmd_count;
            if (last_time > max_time) max_time = last_time;
            if (min_time == 0.0 || last_time < min_time) min_time = last_time;
            time_print(user_text, argv[2], last_time);
        }

        free_argv(m_argv);
    }

    /* Clean up loaded blocked commands */
    for (int i = 0; blocked_commands[i]; i++)
        free(blocked_commands[i]);

    return EXIT_SUCCESS;
}
