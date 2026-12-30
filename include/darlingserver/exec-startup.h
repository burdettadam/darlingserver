/* Internal selected-loader startup contract. The sealed environment is caller
 * data; only the matched Server reply selects its startup disposition. */
#ifndef DARLINGSERVER_EXEC_STARTUP_H
#define DARLINGSERVER_EXEC_STARTUP_H

#include <darlingserver/exec-transition.h>

#define DSERVER_EXEC_STARTUP_CONTRACT_VERSION UINT32_C(3)
#define DSERVER_EXEC_STARTUP_ROOT_CAPACITY UINT32_C(4096)
#define DSERVER_EXEC_STANDARD_CLOEXEC UINT32_C(1)
#define DSERVER_EXEC_ENVIRONMENT_MAGIC UINT32_C(0x31564e45) /* ENV1 */
#define DSERVER_EXEC_ENVIRONMENT_VERSION UINT32_C(1)
#define DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE UINT32_C(16)
#define DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT UINT32_C(32768)
#define DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT UINT32_C(1048576)
/* Canonical pointer accounting for the admitted x86_64 loader. */
#define DSERVER_EXEC_ENVIRONMENT_POINTER_SIZE UINT32_C(8)
#define DSERVER_EXEC_ENVIRONMENT_ENV_NAME "__mldr_exec_environment_fd"
#define DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX DSERVER_EXEC_ENVIRONMENT_ENV_NAME "="
#define DSERVER_EXEC_ENVIRONMENT_TEXT_SIZE DSERVER_EXEC_IMAGE_TEXT_SIZE

enum dserver_exec_startup_phase {
	dserver_exec_startup_bind = 1,
	dserver_exec_startup_admit = 2,
	dserver_exec_startup_confirm = 3,
};
enum dserver_exec_startup_disposition {
	dserver_exec_startup_ordinary_restore = 1,
	/* Requires independent observer and descriptor admission. */
	dserver_exec_startup_restricted = 2,
};

/* Only a direct selected checkout may announce protected startup. The
 * subsequent Bind for that exact process and attempt must agree. Neither
 * reply grants credentials or replaces the loader's protected check-in. */
static inline bool dserver_exec_bind_matches_checkout(int checkout, bool spawn, uint32_t disposition) {
	if (!checkout) return disposition == dserver_exec_startup_ordinary_restore;
	return checkout == DSERVER_EXEC_CHECKOUT_PROTECT && !spawn &&
		disposition == dserver_exec_startup_restricted;
}

/* Both plans preserve every open slot. Repair also installs the pinned null
 * resource in each closed slot. Installation and confirmation remain
 * distinct from restricted admission or evidence of native exec completion. */
enum dserver_exec_standard_plan {
	dserver_exec_standard_plan_none = 0,
	dserver_exec_standard_plan_preserve = 1,
	dserver_exec_standard_plan_repair = 2,
};

/* Validate the entire disposition before accepting any returned rights. */
static inline int dserver_exec_standard_plan_valid(uint32_t disposition, uint32_t kind,
	uint32_t original, uint32_t installed) {
	if (original > 7 || installed > 7) return 0;
	if (disposition == dserver_exec_startup_restricted)
		return kind == dserver_exec_standard_plan_repair && installed == 7;
	if (disposition != dserver_exec_startup_ordinary_restore) return 0;
	return (kind == dserver_exec_standard_plan_none && !installed) ||
		(kind == dserver_exec_standard_plan_preserve && installed == original);
}

/* Fixed input/output/error positions describe the sender's current slots.
 * Optional descriptor rights retain objects; neither the slot report nor its
 * flags establish independent native-slot authority for restricted startup. */
static inline bool dserver_exec_standard_descriptor_valid(int descriptor, uint32_t flags) {
	return descriptor >= -1 && !(flags & ~DSERVER_EXEC_STANDARD_CLOEXEC) &&
		(descriptor != -1 || flags == 0);
}

static inline bool dserver_exec_startup_root_valid(const uint8_t* root, size_t length) {
	if (!root || !length || length >= DSERVER_EXEC_STARTUP_ROOT_CAPACITY || root[0] != '/') return false;
	if (length == 1) return true;
	size_t component = 1;
	for (size_t i = 1; i <= length; ++i) {
		if (i < length && root[i] == 0) return false;
		if (i == length || root[i] == '/') {
			size_t count = i - component;
			if (!count || (count == 1 && root[component] == '.') ||
				(count == 2 && root[component] == '.' && root[component + 1] == '.')) return false;
			component = i + 1;
		}
	}
	return true;
}

typedef struct dserver_exec_environment_layout {
	uint32_t count;
	uint32_t string_bytes;
	size_t blob_size;
	size_t storage_size;
} dserver_exec_environment_layout_t;

static inline uint32_t dserver_exec_environment_read32(const uint8_t* bytes) {
	return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
		(uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}
static inline void dserver_exec_environment_write32(uint8_t* bytes, uint32_t value) {
	for (unsigned i = 0; i < 4; ++i) bytes[i] = (uint8_t)(value >> (8 * i));
}
static inline bool dserver_exec_environment_measure(uint32_t count, uint32_t string_bytes,
	dserver_exec_environment_layout_t* output) {
	if (!output || count > DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT ||
		(count == 0 ? string_bytes != 0 : string_bytes < count)) return false;
	uint64_t blob = (uint64_t)DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE + string_bytes;
	uint64_t storage = blob + ((uint64_t)count + 1) * DSERVER_EXEC_ENVIRONMENT_POINTER_SIZE;
	if (storage > DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT) return false;
	dserver_exec_environment_layout_t result = {count, string_bytes, (size_t)blob, (size_t)storage};
	*output = result;
	return true;
}
static inline bool dserver_exec_environment_encode(uint8_t* header, size_t capacity,
	uint32_t count, uint32_t string_bytes) {
	dserver_exec_environment_layout_t layout;
	if (!header || capacity < DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE ||
		!dserver_exec_environment_measure(count, string_bytes, &layout)) return false;
	dserver_exec_environment_write32(header, DSERVER_EXEC_ENVIRONMENT_MAGIC);
	dserver_exec_environment_write32(header + 4, DSERVER_EXEC_ENVIRONMENT_VERSION);
	dserver_exec_environment_write32(header + 8, count);
	dserver_exec_environment_write32(header + 12, string_bytes);
	return true;
}
static inline bool dserver_exec_environment_decode(const uint8_t* bytes, size_t length,
	dserver_exec_environment_layout_t* output) {
	if (!bytes || !output || length < DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE ||
		dserver_exec_environment_read32(bytes) != DSERVER_EXEC_ENVIRONMENT_MAGIC ||
		dserver_exec_environment_read32(bytes + 4) != DSERVER_EXEC_ENVIRONMENT_VERSION) return false;
	dserver_exec_environment_layout_t result;
	if (!dserver_exec_environment_measure(dserver_exec_environment_read32(bytes + 8),
		dserver_exec_environment_read32(bytes + 12), &result) || result.blob_size != length) return false;
	*output = result;
	return true;
}
static inline bool dserver_exec_environment_validate(const uint8_t* bytes, size_t length,
	dserver_exec_environment_layout_t* output) {
	dserver_exec_environment_layout_t result;
	if (!output || !dserver_exec_environment_decode(bytes, length, &result)) return false;
	uint32_t entries = 0;
	for (size_t i = DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE; i < length; ++i)
		if (bytes[i] == 0 && ++entries > result.count) return false;
	if (entries != result.count || (result.string_bytes && bytes[length - 1] != 0)) return false;
	*output = result;
	return true;
}

static inline bool dserver_exec_environment_is_env(const char* entry) {
	const char* prefix = DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX;
	if (!entry) return false;
	while (*prefix) if (*entry++ != *prefix++) return false;
	return true;
}
static inline bool dserver_exec_environment_format(char* output, size_t capacity, int descriptor) {
	return dserver_exec_image_format(output, capacity, descriptor);
}
static inline bool dserver_exec_environment_from_env(const char* const* environment,
	int* descriptor, bool* present) {
	if (!descriptor || !present) return false;
	int parsed = -1;
	bool found = false;
	if (environment) for (size_t i = 0; environment[i]; ++i) {
		if (!dserver_exec_environment_is_env(environment[i])) continue;
		if (found || !dserver_exec_image_parse(environment[i] +
			sizeof(DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX) - 1, &parsed)) return false;
		found = true;
	}
	*descriptor = parsed;
	*present = found;
	return true;
}

#endif
