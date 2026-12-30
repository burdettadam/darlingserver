// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-writable-roots.hpp>
#include <darlingserver/protected-installation.hpp>
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <new>
#include <sys/prctl.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::Filesystem {
namespace {
int rootDirectory(const Object& object, bool privateParent) {
	NativeMetadata m{};
	if (int error = object.metadata(m)) return error;
	struct statfs fs{};
	if (fstatfs(object.descriptor(), &fs)) return -errno;
	if (fs.f_type != EXT4_SUPER_MAGIC) return -ENOTSUP;
	if (!S_ISDIR(m.mode) || m.owner != 0 || (m.mode & 0022)) return -EPERM;
	if (privateParent && (m.group != 0 || (m.mode & 07777) != 0700)) return -EPERM;
	return ProtectedInstallation::unmappedMount(object.descriptor());
}
int childDirectory(const Object& object, const NativeMetadata& parent, uid_t uid, gid_t gid) {
	NativeMetadata m{};
	if (int error = object.metadata(m)) return error;
	if (!S_ISDIR(m.mode) || (m.mode & 07777) != 0700 || m.owner != uid || m.group != gid) return -EPERM;
	if (m.mountId != parent.mountId || sameNativeIdentity(m,parent)) return -EXDEV;
	return ProtectedInstallation::unmappedMount(object.descriptor());
}
int openDirectory(int parent, const char* component, Object& output) {
	FD fd(openat(parent, component, O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
	return fd.fd() < 0 ? -errno : Object::pin(fd.fd(),output);
}
int same(int fd, const Object& expected) {
	Object observed; if (int error = Object::pin(fd,observed)) return error;
	NativeMetadata a{},b{};
	if (int error = observed.metadata(a)) return error;
	if (int error = expected.metadata(b)) return error;
	return sameNativeIdentity(a,b) ? 0 : -ESTALE;
}
}
int StartupWritableRoots::capture(const char* path, uid_t uid, gid_t gid,
	std::shared_ptr<const StartupWritableRoots>& output) {
	if (output) return -EBUSY;
	if (geteuid() != 0) return -EPERM;
	if (!path || path[0] != '/' || !path[1] || !uid || !gid ||
		uid == static_cast<uid_t>(-1) || gid == static_cast<gid_t>(-1)) return -EINVAL;
	try {
		std::string absolute(path);
		if (absolute.size() > 4095 || absolute.back() == '/') return -EINVAL;
		auto candidate = std::make_shared<StartupWritableRoots>();
		Object current;
		FD root(open("/",O_PATH|O_DIRECTORY|O_CLOEXEC));
		if (root.fd()<0) return -errno;
		if (int error = Object::pin(root.fd(),current)) return error;
		for (size_t at=1;;) {
			if (int error = rootDirectory(current,false)) return error;
			size_t end=absolute.find('/',at);
			std::string part=absolute.substr(at,end==std::string::npos?end:end-at);
			if (!Records::validName(part)) return -EINVAL;
			Object next;
			if (int error = openDirectory(current.descriptor(),part.c_str(),next)) return error;
			current=std::move(next);
			if (end==std::string::npos) break;
			at=end+1;
		}
		if (int error = rootDirectory(current,true)) return error;
		candidate->_parent=std::move(current);
		NativeMetadata parent{};
		if (int error = candidate->_parent.metadata(parent)) return error;
		if (int error = openDirectory(candidate->_parent.descriptor(),"data",candidate->_data)) return error;
		if (int error = openDirectory(candidate->_parent.descriptor(),"stage",candidate->_stage)) return error;
		for (const auto* child : {&candidate->_data,&candidate->_stage})
			if (int error = childDirectory(*child,parent,uid,gid)) return error;
		NativeMetadata d{},s{};
		if (int error = candidate->_data.metadata(d)) return error;
		if (int error = candidate->_stage.metadata(s)) return error;
		if (sameNativeIdentity(d,s)) return -EINVAL;
		candidate->_server=getpid(); candidate->_uid=uid; candidate->_gid=gid;
		output=std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int StartupWritableRoots::status(int data, int stage) const {
	if (_server!=getpid() || getuid()!=_uid || geteuid()!=_uid || getgid()!=_gid || getegid()!=_gid) return -EPERM;
	if (int error=ProtectedInstallation::environment()) return error;
	if (prctl(PR_GET_DUMPABLE,0UL,0UL,0UL,0UL)!=0 || prctl(PR_GET_NO_NEW_PRIVS,0UL,0UL,0UL,0UL)!=1) return -EPERM;
	if (int error=rootDirectory(_parent,true)) return error;
#if defined(SYS_faccessat2) && defined(AT_EMPTY_PATH)
	if (syscall(SYS_faccessat2,_parent.descriptor(),"",X_OK,AT_EACCESS|AT_EMPTY_PATH)==0 || errno!=EACCES) return -EPERM;
#else
	return -ENOTSUP;
#endif
	if (int error=same(data,_data)) return error;
	if (int error=same(stage,_stage)) return error;
	NativeMetadata parent{};
	if (int error=_parent.metadata(parent)) return error;
	if (int error=childDirectory(_data,parent,_uid,_gid)) return error;
	return childDirectory(_stage,parent,_uid,_gid);
}
int StartupWritableRoots::pin(const std::vector<std::string>& paths, WritableObjectPins& output) const {
	if (int error=status(_data.descriptor(),_stage.descriptor())) return error;
	if (paths.empty() || paths.size()>Records::maxEdges+1) return -EINVAL;
	try {
		WritableObjectPins candidate;
		for (const auto& path: paths) {
			if (path.size()>Records::maxRelativePathBytes || (!path.empty() && path.front()=='/')) return -EINVAL;
			if (!candidate.emplace(path,nullptr).second) return -EINVAL;
		}
		if (!candidate.count("")) return -ENODATA;
		// The ordered inventory always visits a parent before its children.
		// Open one component per retained directory. A valid 4096-byte
		// relative path plus its terminator cannot fit in one openat2 call.
		for (auto& [path, pin] : candidate) {
			FD fd;
			if (path.empty()) fd=FD(fcntl(_data.descriptor(),F_DUPFD_CLOEXEC,3));
			else {
#if defined(SYS_openat2)
				open_how how{}; how.flags=O_PATH|O_NOFOLLOW|O_CLOEXEC;
				how.resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV;
				const auto slash = path.rfind('/');
				const auto name = path.substr(slash == std::string::npos ? 0 : slash + 1);
				if (!Records::validName(name)) return -EINVAL;
				auto parent = candidate.find(slash == std::string::npos ? "" : path.substr(0,slash));
				if (parent == candidate.end() || !parent->second) return -ENODATA;
				fd=FD(syscall(SYS_openat2,parent->second->descriptor(),name.c_str(),&how,sizeof(how)));
#else
				return -ENOTSUP;
#endif
			}
			if (fd.fd()<0) return -errno;
			auto object=std::make_shared<Object>();
			if (int error=Object::pin(fd.fd(),*object)) return error;
			pin=std::move(object);
		}
		if (int error=status(_data.descriptor(),_stage.descriptor())) return error;
		output=std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}
