// tree.c — Tree object serialization and construction
//
// PROVIDED functions: get_file_mode, tree_parse, tree_serialize
// TODO functions:     tree_from_index (IMPLEMENTED)
// Implementation Details: Recursive tree building from index entries, supports nested directories.
//
// Binary tree format (per entry, concatenated with no separators):
//   "<mode-as-ascii-octal> <name>\0<32-byte-binary-hash>"
//
// Example single entry (conceptual):
//   "100644 hello.txt\0" followed by 32 raw bytes of SHA-256

#include "tree.h"
#include "index.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <errno.h>

// Forward declarations from object.c
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out);
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out);

// Temporary stub for index_load to satisfy Phase 2 unit tests (which don't call tree_from_index)
// This is because the provided Makefile does not link index.o into the test_tree binary.
__attribute__((weak)) int index_load(Index *index) { (void)index; return -1; }

// ─── Mode Constants ─────────────────────────────────────────────────────────

#define MODE_FILE      0100644
#define MODE_EXEC      0100755
#define MODE_DIR       0040000

// ─── PROVIDED ───────────────────────────────────────────────────────────────

// Determine the object mode for a filesystem path.
uint32_t get_file_mode(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return 0;

    if (S_ISDIR(st.st_mode))  return MODE_DIR;
    if (st.st_mode & S_IXUSR) return MODE_EXEC;
    return MODE_FILE;
}

// Parse binary tree data into a Tree struct safely.
// Returns 0 on success, -1 on parse error.
int tree_parse(const void *data, size_t len, Tree *tree_out) {
    tree_out->count = 0;
    const uint8_t *ptr = (const uint8_t *)data;
    const uint8_t *end = ptr + len;

    while (ptr < end && tree_out->count < MAX_TREE_ENTRIES) {
        TreeEntry *entry = &tree_out->entries[tree_out->count];

        // 1. Safely find the space character for the mode
        const uint8_t *space = memchr(ptr, ' ', end - ptr);
        if (!space) return -1; // Malformed data

        // Parse mode into an isolated buffer
        char mode_str[16] = {0};
        size_t mode_len = space - ptr;
        if (mode_len >= sizeof(mode_str)) return -1;
        memcpy(mode_str, ptr, mode_len);
        entry->mode = strtol(mode_str, NULL, 8);

        ptr = space + 1; // Skip space

        // 2. Safely find the null terminator for the name
        const uint8_t *null_byte = memchr(ptr, '\0', end - ptr);
        if (!null_byte) return -1; // Malformed data

        size_t name_len = null_byte - ptr;
        if (name_len >= sizeof(entry->name)) return -1;
        memcpy(entry->name, ptr, name_len);
        entry->name[name_len] = '\0'; // Ensure null-terminated

        ptr = null_byte + 1; // Skip null byte

        // 3. Read the 32-byte binary hash
        if (ptr + HASH_SIZE > end) return -1; 
        memcpy(entry->hash.hash, ptr, HASH_SIZE);
        ptr += HASH_SIZE;

        tree_out->count++;
    }
    return 0;
}

// Helper for qsort to ensure consistent tree hashing
static int compare_tree_entries(const void *a, const void *b) {
    return strcmp(((const TreeEntry *)a)->name, ((const TreeEntry *)b)->name);
}

// Serialize a Tree struct into binary format for storage.
// Caller must free(*data_out).
// Returns 0 on success, -1 on error.
int tree_serialize(const Tree *tree, void **data_out, size_t *len_out) {
    // Estimate max size: (6 bytes mode + 1 byte space + 256 bytes name + 1 byte null + 32 bytes hash) per entry
    size_t max_size = tree->count * 296; 
    uint8_t *buffer = malloc(max_size);
    if (!buffer) return -1;

    // Create a mutable copy to sort entries (Git requirement for deterministic hashing)
    Tree sorted_tree = *tree;
    qsort(sorted_tree.entries, sorted_tree.count, sizeof(TreeEntry), compare_tree_entries);

    size_t offset = 0;
    for (int i = 0; i < sorted_tree.count; i++) {
        const TreeEntry *entry = &sorted_tree.entries[i];
        
        // Write mode and name (%o writes octal correctly for Git standards)
        int written = sprintf((char *)buffer + offset, "%o %s", entry->mode, entry->name);
        offset += written + 1; // +1 to step over the null terminator written by sprintf
        
        // Write binary hash
        memcpy(buffer + offset, entry->hash.hash, HASH_SIZE);
        offset += HASH_SIZE;
    }

    *data_out = buffer;
    *len_out = offset;
    return 0;
}

// ─── TODO: Implement these ──────────────────────────────────────────────────

// Recursive helper to build a tree from index entries starting with a specific prefix.
// Returns the ObjectID of the created tree object.
static int write_tree_recursive(IndexEntry *entries, int count, int depth, ObjectID *id_out) {
    Tree tree;
    tree.count = 0;

    for (int i = 0; i < count; i++) {
        if (tree.count >= MAX_TREE_ENTRIES) {
            fprintf(stderr, "error: tree entry limit exceeded\n");
            return -1;
        }
        // Group entries by the next path component.
        
        char *path = entries[i].path;
        // Skip leading depth components
        for (int d = 0; d < depth; d++) {
            char *slash = strchr(path, '/');
            if (slash) path = slash + 1;
            else break;
        }

        char *slash = strchr(path, '/');
        if (slash) {
            // It's a subdirectory
            char dirname[256];
            size_t dir_len = slash - path;
            strncpy(dirname, path, dir_len);
            dirname[dir_len] = '\0';

            // Check if we already handled this directory in this tree level
            int exists = 0;
            for (int j = 0; j < tree.count; j++) {
                if (strcmp(tree.entries[j].name, dirname) == 0) {
                    exists = 1;
                    break;
                }
            }
            if (exists) continue;

            // Group all entries under this directory
            int sub_count = 0;
            for (int j = i; j < count; j++) {
                // Simplified: logic to find all entries starting with current prefix + dirname + '/'
                // But since index is sorted, they are contiguous.
                // For simplicity in this lab logic, we find the range.
                if (strncmp(entries[j].path + (path - entries[j].path), dirname, dir_len) == 0 &&
                    entries[j].path[path - entries[j].path + dir_len] == '/') {
                    sub_count++;
                } else {
                    break;
                }
            }

            ObjectID sub_tree_id;
            if (write_tree_recursive(&entries[i], sub_count, depth + 1, &sub_tree_id) != 0)
                return -1;

            TreeEntry *new_entry = &tree.entries[tree.count++];
            new_entry->mode = MODE_DIR;
            strcpy(new_entry->name, dirname);
            new_entry->hash = sub_tree_id;

            i += sub_count - 1; // Skip the entries we just processed recursively
        } else {
            // It's a file at the current level
            TreeEntry *new_entry = &tree.entries[tree.count++];
            new_entry->mode = entries[i].mode;
            strcpy(new_entry->name, path);
            new_entry->hash = entries[i].hash;
        }
    }

    void *data;
    size_t len;
    if (tree_serialize(&tree, &data, &len) != 0) return -1;
    int rc = object_write(OBJ_TREE, data, len, id_out);
    free(data);
    return rc;
}

int tree_from_index(ObjectID *id_out) {
    Index index;
    if (index_load(&index) != 0) return -1;
    if (index.count == 0) {
        // Handle empty repository state - create empty root tree
        Tree empty_tree = { .count = 0 };
        void *data;
        size_t len;
        if (tree_serialize(&empty_tree, &data, &len) != 0) return -1;
        int rc = object_write(OBJ_TREE, data, len, id_out);
        free(data);
        return rc;
    }
    return write_tree_recursive(index.entries, index.count, 0, id_out);
}