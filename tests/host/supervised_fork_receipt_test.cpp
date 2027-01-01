// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/message.hpp>
#include <cassert>
#include <cstring>
#include <thread>
#include <sys/un.h>
using namespace DarlingServer;
using Wire = SupervisorForkProtocol;
using Receipt = SupervisedForkReplyReceipt;
// Deterministic cancellation at the exact send boundary, without changing
// production transport code or introducing a second runtime observer.
static SupervisedForkLease* cancelInSend = nullptr;
static bool cancelAfterSend = false, cancellationObserved = false;
static const SupervisedForkFinalization* commitmentInSend = nullptr;
static int receiptPeerInSend = -1;
static bool receiptObservedInSend = false;
extern "C" ssize_t __real_send(int, const void*, size_t, int);
extern "C" ssize_t __wrap_send(int fd, const void* bytes, size_t size, int flags) {
    auto cancel = [] {
        cancelInSend->cancel();
        assert(cancelInSend->installed() && !cancelInSend->finalized());
        if (commitmentInSend) assert(commitmentInSend->committed());
        cancellationObserved = true;
    };
    if (cancelInSend && !cancelAfterSend) cancel();
    const auto sent = __real_send(fd, bytes, size, flags);
    if (cancelInSend && cancelAfterSend) {
        cancel();
        if (receiptPeerInSend >= 0 && sent == static_cast<ssize_t>(sizeof(Wire::Frame))) {
            Wire::Frame observed{};
            assert(recv(receiptPeerInSend, &observed, sizeof(observed), MSG_DONTWAIT) == sizeof(observed));
            assert(le32toh(observed.format) == static_cast<uint32_t>(Wire::Phase::Finalized));
            assert(commitmentInSend && commitmentInSend->committed() && !cancelInSend->finalized());
            receiptObservedInSend = true;
        }
    }
    return sent;
}
namespace DarlingServer {
class SupervisedForkReceiptFixture {
public:
    static std::shared_ptr<SupervisedForkLease> lease(FD channel,
            const SupervisorStandardProtocol::Binding& parent, bool installed = true, bool direct = false) {
        auto lease = std::shared_ptr<SupervisedForkLease>(new SupervisedForkLease(
            std::move(channel), parent, 7, Wire::selectedOperation, {}, direct ?
                SupervisedForkLease::TerminalMode::Restoration : SupervisedForkLease::TerminalMode::Receiver));
        lease->_outcome->store(installed ? SupervisedForkLease::Outcome::Installed : SupervisedForkLease::Outcome::Pending);
        return lease;
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    static std::shared_ptr<SupervisedForkLease> inherited(FD channel, const Wire::InheritedParent& parent,
            const std::shared_ptr<const SupervisedForkFinalization>& birth) {
        auto lease=std::shared_ptr<SupervisedForkLease>(new SupervisedForkLease(
            std::move(channel),parent,birth,7,Wire::selectedOperation+1,{}));
        Wire::Frame reply{};
        assert(!lease->encodeFrame(Wire::Phase::Birth, reply));
        assert(!lease->matchFrame(reply, Wire::Phase::Birth));
        assert(lease->matchFrame(reply, Wire::Phase::BoundAck) == -ESTALE);
        reply.operation = htole64(Wire::selectedOperation + 2);
        assert(lease->matchFrame(reply, Wire::Phase::Birth) == -ESTALE);
        lease->_outcome->store(SupervisedForkLease::Outcome::Installed);
        return lease;
    }
    static int restored(const std::shared_ptr<SupervisedForkLease>& lease,
            const Wire::RestorationReceipt& proof, std::shared_ptr<Receipt>& reply) {
        return Receipt::restored(lease, proof, reply);
    }
#endif
    static void terminal(const std::shared_ptr<SupervisedForkLease>& lease) {
        assert(lease->_outcome->load() == SupervisedForkLease::Outcome::Pending);
        lease->_parentTerminals = Wire::TerminalNumbers{4, 5, 6};
    }
    static void install(const std::shared_ptr<SupervisedForkLease>& lease) {
        auto pending = SupervisedForkLease::Outcome::Pending;
        assert(lease->_outcome->compare_exchange_strong(pending, SupervisedForkLease::Outcome::Installed));
    }
    static void fill(const std::shared_ptr<SupervisedForkLease>& lease) {
        char byte = 0;
        while (send(lease->_channel.fd(), &byte, 1, MSG_DONTWAIT|MSG_NOSIGNAL) == 1) {}
        assert(errno == EAGAIN);
    }
    static auto outcome(const std::shared_ptr<SupervisedForkLease>& lease) { return lease->_outcome; }
    static bool cancelled(const std::shared_ptr<SupervisedForkLease>& lease) {
        return lease->_outcome->load() == SupervisedForkLease::Outcome::Cancelled;
    }
};
}
struct Fixture {
    SupervisorStandardProtocol::Binding parent;
    FD peer;
    std::shared_ptr<SupervisedForkLease> lease;
    explicit Fixture(bool installed = true, bool direct = false) {
        int pair[2]; assert(!socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, pair));
        parent.nativeProcess = getpid(); parent.processIdentity = 11; parent.imageSequence = parent.attempt = 1;
        parent.phase = dserver_exec_startup_admit;
        lease = SupervisedForkReceiptFixture::lease(FD(pair[0]), parent, installed, direct); peer = FD(pair[1]);
    }
    std::shared_ptr<Receipt> receipt(Receipt::Role role) {
        std::shared_ptr<Receipt> result;
        assert(!Receipt::create(lease, role, result)); return result;
    }
    void empty() { Wire::Frame packet{}; assert(recv(peer.fd(), &packet, sizeof(packet), MSG_DONTWAIT) < 0 && errno == EAGAIN); }
    void finalized() {
        Wire::Frame packet{}; assert(recv(peer.fd(), &packet, sizeof(packet), MSG_DONTWAIT) == sizeof(packet));
        assert(!Wire::match(packet, parent, 7, Wire::selectedOperation, Wire::Phase::Finalized));
        assert(lease->finalized()); empty();
    }
};
static void attach(Message& message, std::shared_ptr<Receipt> receipt) {
    message.setSendNotificationCallback([receipt] { receipt->sent(); });
    message.setSendFailureCallback([receipt](int) { receipt->failed(); });
}
struct ReplyPeer {
    FD sender{socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    FD receiver{socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0)};
    sockaddr_un address{};
    ReplyPeer() {
        static unsigned next;
        address.sun_family = AF_UNIX;
        const int length = snprintf(address.sun_path+1, sizeof(address.sun_path)-1,
            "burdettie-receipt-%d-%u", getpid(), ++next);
        assert(length > 0 && length < static_cast<int>(sizeof(address.sun_path)-1));
        assert(!bind(receiver.fd(), reinterpret_cast<sockaddr*>(&address), sizeof(address)));
    }
    Message message(std::shared_ptr<Receipt> receipt) {
        Message message(8,0); message.setAddress(Address(address)); attach(message,std::move(receipt)); return message;
    }
    void received() { char bytes[8]; assert(recv(receiver.fd(),bytes,sizeof(bytes),MSG_DONTWAIT)==sizeof(bytes)); }
};
int main() {
    alarm(15);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    {
        int pair[2];
        assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));
        FD peer(pair[1]);
        const Wire::InheritedParent origin{{1,getpid(),11,0},Wire::selectedOperation};
        Fixture creator;
        auto birth = creator.lease->finalization();
        assert(!birth->completed(origin.birthOperation));
        creator.receipt(Receipt::Role::ParentReady)->sent();
        creator.receipt(Receipt::Role::Checkin)->sent();
        creator.finalized();
        assert(birth->completedBy(7, origin.birthOperation));
        assert(!birth->completedBy(8, origin.birthOperation));
        assert(!birth->completed(origin.birthOperation + 1));
        auto lease=SupervisedForkReceiptFixture::inherited(FD(pair[0]),origin,birth);
        std::shared_ptr<Receipt> parent,child;
        assert(!Receipt::create(lease,Receipt::Role::ParentReady,parent));
        assert(!Receipt::create(lease,Receipt::Role::Checkin,child));
        parent->sent();
        Wire::InheritedFrame packet{};
        assert(recv(peer.fd(),&packet,sizeof(packet),MSG_DONTWAIT)<0 && errno==EAGAIN);
        assert(!lease->finalized());
        child->sent();
        assert(recv(peer.fd(),&packet,sizeof(packet),MSG_DONTWAIT)==sizeof(packet));
        assert(lease->finalized());
        assert(!Wire::matchInherited(packet,origin,getpid(),7,Wire::selectedOperation+1,Wire::Phase::Finalized));
        assert(Wire::matchInherited(packet,origin,getpid(),7,Wire::selectedOperation+1,Wire::Phase::Installed)==-ESTALE);
        assert(!Wire::validPhase(static_cast<Wire::Phase>(le32toh(packet.format))));
        int stalePair[2];
        assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,stalePair));
        FD stalePeer(stalePair[1]);
        auto stale = SupervisedForkReceiptFixture::inherited(FD(stalePair[0]),origin,birth);
        std::shared_ptr<Receipt> first,second;
        assert(!Receipt::create(stale,Receipt::Role::ParentReady,first));
        assert(!Receipt::create(stale,Receipt::Role::Checkin,second));
        first->sent();
        birth.reset();
        second->sent();
        assert(SupervisedForkReceiptFixture::cancelled(stale));
        assert(recv(stalePeer.fd(),&packet,sizeof(packet),MSG_DONTWAIT)==0);
    }
    {
        Fixture fixture(false, true);
        assert(fixture.lease->preparedTerminals(7, Wire::selectedOperation, {}, nullptr) == -EPROTO);
        SupervisedForkReceiptFixture::install(fixture.lease);
        auto parent = fixture.receipt(Receipt::Role::ParentReady);
        auto child = fixture.receipt(Receipt::Role::Checkin);
        parent->sent();
        child->sent();
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture(false, true);
        SupervisedForkReceiptFixture::terminal(fixture.lease);
        Wire::RestorationReceipt proof{};
        assert(!Wire::encodeTerminals(fixture.parent, 7, Wire::selectedOperation, {4,5,6}, proof));
        Wire::RestorationPrepared prepared{};
        assert(!Wire::encodeTerminals(fixture.parent, 7, Wire::selectedOperation, {4,5,6}, prepared));
        Wire::TerminalNumbers slots{};
        assert(!Wire::decodeTerminals(prepared, fixture.parent, 7, Wire::selectedOperation, slots));
        assert((slots == Wire::TerminalNumbers{4,5,6}));
        prepared.binding.format = htole32(static_cast<uint32_t>(Wire::Phase::Prepared));
        assert(Wire::decodeTerminals(prepared, fixture.parent, 7, Wire::selectedOperation, slots) == -ESTALE);
        for (size_t i = 0; i < sizeof(proof); ++i) {
            auto changed = proof;
            reinterpret_cast<unsigned char*>(&changed)[i] ^= 1;
            assert(Wire::matchRestoration(changed, fixture.parent, 7, Wire::selectedOperation, {4,5,6}) == -ESTALE);
        }
        std::shared_ptr<Receipt> reply;
        assert(!SupervisedForkReceiptFixture::restored(fixture.lease, proof, reply));
        ReplyPeer peer;
        MessageQueue queue;
        queue.push(peer.message(std::move(reply)));
        SupervisedForkReceiptFixture::install(fixture.lease);
        fixture.receipt(Receipt::Role::ParentReady)->sent();
        fixture.receipt(Receipt::Role::Checkin)->sent();
        fixture.empty();
        assert(queue.sendMany(peer.sender.fd()));
        peer.received();
        fixture.finalized();
    }
    for (int scenario = 0; scenario < 5; ++scenario) {
        Fixture fixture(false, scenario != 4);
        SupervisedForkReceiptFixture::terminal(fixture.lease);
        Wire::RestorationReceipt proof{};
        assert(!Wire::encodeTerminals(fixture.parent, 7, Wire::selectedOperation, {4,5,6}, proof));
        std::shared_ptr<Receipt> reply;
        switch (scenario) {
            case 0:
                assert(Receipt::create(fixture.lease, Receipt::Role::TerminalReceiver, reply) == -ESTALE);
                break;
            case 1:
                std::swap(proof.numbers[0], proof.numbers[2]);
                assert(SupervisedForkReceiptFixture::restored(fixture.lease, proof, reply) == -ESTALE);
                break;
            case 2:
                assert(!SupervisedForkReceiptFixture::restored(fixture.lease, proof, reply));
                reply->failed();
                break;
            case 3: {
                std::shared_ptr<Receipt> duplicate;
                assert(!SupervisedForkReceiptFixture::restored(fixture.lease, proof, reply));
                assert(SupervisedForkReceiptFixture::restored(fixture.lease, proof, duplicate) == -EALREADY);
                break;
            }
            case 4:
                assert(SupervisedForkReceiptFixture::restored(fixture.lease, proof, reply) == -ESTALE);
                break;
        }
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
#endif
    {
        Fixture fixture(false);
        SupervisedForkReceiptFixture::terminal(fixture.lease);
        ReplyPeer peer;
        MessageQueue queue;
        queue.push(peer.message(fixture.receipt(Receipt::Role::TerminalReceiver)));
        SupervisedForkReceiptFixture::install(fixture.lease);
        fixture.receipt(Receipt::Role::ParentReady)->sent();
        fixture.receipt(Receipt::Role::Checkin)->sent();
        fixture.empty();
        assert(!fixture.lease->finalized());
        assert(queue.sendMany(peer.sender.fd()));
        peer.received();
        fixture.finalized();
    }
    {
        Fixture fixture(false);
        SupervisedForkReceiptFixture::terminal(fixture.lease);
        fixture.receipt(Receipt::Role::TerminalReceiver)->failed();
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture;
        ReplyPeer parent, child;
        MessageQueue first, second;
        auto finalization = fixture.lease->finalization();
        assert(!finalization->committed());
        auto parentMessage = parent.message(fixture.receipt(Receipt::Role::ParentReady));
        auto childMessage = child.message(fixture.receipt(Receipt::Role::Checkin));
        first.push(std::move(parentMessage)); second.push(std::move(childMessage));
        fixture.empty(); // Queuing/defer alone never produces Finalized.
        assert(first.sendMany(parent.sender.fd())); parent.received(); fixture.empty();
        assert(second.sendMany(child.sender.fd())); child.received(); fixture.finalized();
        fixture.lease.reset();
        assert(finalization->committed()); // Read-only provenance retains no lease rights.
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        std::thread a([parent] { parent->sent(); }), b([child] { child->sent(); });
        a.join(); b.join(); fixture.finalized();
        parent->sent(); child->sent(); fixture.empty(); // No duplicate packet.
    }
    {
        Fixture fixture;
        { Message abandoned(8,0); attach(abandoned,fixture.receipt(Receipt::Role::Checkin)); }
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
        char byte; assert(recv(fixture.peer.fd(),&byte,1,MSG_DONTWAIT)==0);
    }
    {
        Fixture fixture;
        { MessageQueue deferred; ReplyPeer peer;
          deferred.push(peer.message(fixture.receipt(Receipt::Role::ParentReady))); fixture.empty(); }
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture;
        ReplyPeer gone; MessageQueue queue;
        auto message = gone.message(fixture.receipt(Receipt::Role::Checkin));
        gone.receiver = FD();
        queue.pushAndSend(std::move(message), gone.sender.fd());
        assert(queue.empty() && SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady);
        std::shared_ptr<Receipt> duplicate;
        assert(Receipt::create(fixture.lease,Receipt::Role::ParentReady,duplicate)==-EALREADY);
        parent->sent(); assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture(false);
        std::shared_ptr<Receipt> child;
        assert(Receipt::create(fixture.lease,Receipt::Role::Checkin,child)==-ESTALE);
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    for (bool after : {false, true}) {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        auto finalization = fixture.lease->finalization();
        cancelInSend = fixture.lease.get(); cancelAfterSend = after; cancellationObserved = false;
        commitmentInSend = finalization.get(); receiptObservedInSend = false;
        receiptPeerInSend = after ? fixture.peer.fd() : -1;
        parent->sent(); child->sent();
        cancelInSend = nullptr; commitmentInSend = nullptr; receiptPeerInSend = -1;
        assert(cancellationObserved && finalization->committed());
        if (after) { assert(receiptObservedInSend && fixture.lease->finalized()); fixture.empty(); }
        else fixture.finalized();
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        fixture.peer = FD();
        auto finalization = fixture.lease->finalization();
        cancelInSend = fixture.lease.get(); cancelAfterSend = true; cancellationObserved = false;
        commitmentInSend = finalization.get();
        parent->sent(); child->sent(); cancelInSend = nullptr; commitmentInSend = nullptr;
        assert(cancellationObserved && !finalization->committed() && SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        fixture.peer = FD(); // Nonblocking Finalized failure must cancel.
        parent->sent(); child->sent(); assert(SupervisedForkReceiptFixture::cancelled(fixture.lease));
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        SupervisedForkReceiptFixture::fill(fixture.lease);
        parent->sent(); child->sent();
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease) && !fixture.lease->finalized());
    }
    {
        Fixture fixture;
        // Retaining only the transport outcome never keeps lease rights alive.
        auto outcome = SupervisedForkReceiptFixture::outcome(fixture.lease);
        auto finalization = fixture.lease->finalization();
        fixture.lease.reset();
        char byte; assert(recv(fixture.peer.fd(),&byte,1,MSG_DONTWAIT)==0);
        assert(!finalization->committed() && outcome.use_count() == 2);
    }
    {
        Fixture fixture;
        auto parent = fixture.receipt(Receipt::Role::ParentReady), child = fixture.receipt(Receipt::Role::Checkin);
        fixture.lease->cancel(); parent->sent(); child->sent();
        assert(SupervisedForkReceiptFixture::cancelled(fixture.lease) && !fixture.lease->finalized());
    }
}
