#ifndef _DARLINGSERVER_IMAGE_GENERATION_HPP_
#define _DARLINGSERVER_IMAGE_GENERATION_HPP_

#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/filesystem-records.hpp>

namespace DarlingServer::Filesystem {
class FilesystemAuthority;

// The publisher's explicit random 128-bit identifier, in its canonical textual
// representation. The 32 ASCII bytes map exactly to Records::GenerationId;
// neither a payload digest nor a host identity supplies this identifier.
using PublishedGenerationId = std::string;

// Complete bounded input, never a native protection or production admission
// token. Only the ordinary development publication kind can be loaded here.
// Every descriptor retained by this type is read-only or O_PATH. No descriptor
// is exposed, and the typed authority constructor uses this exact retained tree.
// The native caller can still change its own files: revalidation is a bounded
// observation, not kernel-enforced immutability or concurrent-writer exclusion.
class PublishedGeneration {
	struct Contents;
	std::shared_ptr<const Contents> _contents;
	friend class FilesystemAuthority;
public:
	PublishedGeneration() = default;
	static int readDevelopmentAt(int borrowedGenerationDirectory,
		const PublishedGenerationId& expectedGeneration, PublishedGeneration& output);
	explicit operator bool() const noexcept { return bool(_contents); }
	PublishedGenerationId identifier() const;
	DeclarationGeneration manifestDigest() const noexcept;
	size_t entryCount() const noexcept;
	// Recheck every retained name, object observation, input byte, symlink text
	// and payload digest. Failure does not mutate the source or this snapshot.
	int revalidate() const;
};
}
#endif
