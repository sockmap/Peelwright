#include "parse.h"

#include <stdlib.h>

typedef struct offset_set {
    uint32_t *slots;
    size_t capacity;
    size_t count;
} offset_set;

typedef struct resource_walk {
    pw_image *image;
    byte_view root;
    offset_set visited;
    pe_resource_key path[MAX_RESOURCE_DEPTH];
    uint32_t entries_seen;
} resource_walk;

static bool insert_slot(uint32_t *slots, size_t capacity, uint32_t value)
{
    size_t slot = (value * 2654435761u) & (capacity - 1);
    while (slots[slot] != 0) {
        if (slots[slot] == value) {
            return false;
        }
        slot = (slot + 1) & (capacity - 1);
    }
    slots[slot] = value;
    return true;
}

static bool grow_set(offset_set *set)
{
    size_t capacity = set->capacity == 0 ? 64 : set->capacity * 2;
    uint32_t *slots = calloc(capacity, sizeof(*slots));
    if (slots == NULL) {
        return false;
    }
    for (size_t i = 0; i < set->capacity; i++) {
        if (set->slots[i] != 0) {
            insert_slot(slots, capacity, set->slots[i]);
        }
    }
    free(set->slots);
    set->slots = slots;
    set->capacity = capacity;
    return true;
}

static bool visit_directory(resource_walk *walk, uint32_t offset)
{
    if (walk->visited.count * 2 >= walk->visited.capacity && !grow_set(&walk->visited)) {
        walk->image->out_of_memory = true;
        return false;
    }
    if (!insert_slot(walk->visited.slots, walk->visited.capacity, offset + 1)) {
        add_note(walk->image, "The resource tree refers to the same directory more than once; repeats were skipped.");
        return false;
    }
    walk->visited.count++;
    return true;
}

static pe_resource_key read_key(resource_walk *walk, uint32_t value)
{
    pe_resource_key key = {0};
    uint16_t length = 0;
    if ((value & 0x80000000u) == 0) {
        key.id = value;
        return key;
    }
    key.named = true;
    uint32_t offset = value & 0x7FFFFFFFu;
    if (!read_u16(walk->root, offset, &length) || !view_contains(walk->root, (uint64_t)offset + 2, (uint64_t)length * 2)) {
        add_note(walk->image, "At least one resource name points outside the resource data.");
        return key;
    }
    if (length > MAX_NAME_LENGTH || (uint64_t)length * 2 > walk->image->name_budget) {
        add_note(walk->image, "At least one resource name exceeds the size limit and was left empty.");
        return key;
    }
    walk->image->name_budget -= (uint64_t)length * 2;
    key.name = view_slice(walk->root, (uint64_t)offset + 2, (uint64_t)length * 2);
    return key;
}

static void add_resource(resource_walk *walk, uint32_t offset, uint32_t depth)
{
    pw_image *image = walk->image;
    pe_resource entry = {0};
    if (!read_u32(walk->root, offset, &entry.address) || !read_u32(walk->root, (uint64_t)offset + 4, &entry.size) ||
        !read_u32(walk->root, (uint64_t)offset + 8, &entry.code_page)) {
        add_note(image, "At least one resource data entry is outside the resource data.");
        return;
    }
    if (!grow_array((void **)&image->resources, &image->resource_capacity, image->resource_count, sizeof(entry))) {
        image->out_of_memory = true;
        return;
    }
    entry.depth = depth;
    for (uint32_t i = 0; i < 3 && i < depth; i++) {
        entry.path[i] = walk->path[i];
    }
    entry.content = address_view(image, entry.address, entry.size);
    if (entry.content.size != entry.size) {
        add_note(image, "At least one resource declares data outside the file.");
    }
    if (spend_measure(image, entry.content.size)) {
        entry.fingerprint = byte_fingerprint(entry.content);
        entry.measured = true;
    }
    image->resources[image->resource_count++] = entry;
}

static void walk_directory(resource_walk *walk, uint32_t offset, uint32_t depth)
{
    uint16_t named = 0;
    uint16_t numbered = 0;
    if (!read_u16(walk->root, (uint64_t)offset + 12, &named) || !read_u16(walk->root, (uint64_t)offset + 14, &numbered)) {
        add_note(walk->image, "At least one resource directory is outside the resource data.");
        return;
    }
    if (!visit_directory(walk, offset)) {
        return;
    }
    uint32_t total = (uint32_t)named + numbered;
    for (uint32_t i = 0; i < total && !walk->image->out_of_memory; i++) {
        uint32_t name = 0;
        uint32_t target = 0;
        uint64_t entry = (uint64_t)offset + 16 + (uint64_t)i * 8;
        if (!read_u32(walk->root, entry, &name) || !read_u32(walk->root, entry + 4, &target)) {
            add_note(walk->image, "At least one resource directory is cut off.");
            return;
        }
        if (++walk->entries_seen > MAX_RESOURCES) {
            add_note(walk->image, "The resource tree is larger than the supported limit; the rest was skipped.");
            return;
        }
        walk->path[depth] = read_key(walk, name);
        if ((target & 0x80000000u) == 0) {
            add_resource(walk, target, depth + 1);
        } else if (depth + 1 < MAX_RESOURCE_DEPTH) {
            walk_directory(walk, target & 0x7FFFFFFFu, depth + 1);
        } else {
            add_note(walk->image, "The resource tree is nested deeper than %u levels.", MAX_RESOURCE_DEPTH);
        }
    }
}

static bool is_resource_type(const pe_resource *resource, uint32_t type)
{
    return resource->depth > 0 && !resource->path[0].named && resource->path[0].id == type;
}

static void read_known_resources(pw_image *image)
{
    for (size_t i = 0; i < image->resource_count; i++) {
        const pe_resource *resource = &image->resources[i];
        if (is_resource_type(resource, RESOURCE_TYPE_VERSION) && !image->version.present) {
            parse_version(image, resource->content);
        }
        if (is_resource_type(resource, RESOURCE_TYPE_MANIFEST) && image->manifest.size == 0) {
            image->manifest = view_slice(resource->content, 0, MAX_MANIFEST_BYTES);
        }
    }
}

void parse_resources(pw_image *image)
{
    resource_walk walk = {0};
    walk.image = image;
    walk.root = directory_view(image, DIRECTORY_RESOURCE, "resource");
    if (walk.root.size == 0) {
        return;
    }
    walk_directory(&walk, 0, 0);
    free(walk.visited.slots);
    read_known_resources(image);
}
