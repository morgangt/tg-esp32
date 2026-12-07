#include "tgreader/types.h"

namespace tgr {

const char* errorName(ErrorCode c) {
  switch (c) {
    case ErrorCode::Ok: return "Ok";
    case ErrorCode::Busy: return "Busy";
    case ErrorCode::InvalidArgument: return "InvalidArgument";
    case ErrorCode::InvalidState: return "InvalidState";
    case ErrorCode::StaleHandle: return "StaleHandle";
    case ErrorCode::UnknownOperation: return "UnknownOperation";
    case ErrorCode::TooLate: return "TooLate";
    case ErrorCode::AlreadyFinished: return "AlreadyFinished";
    case ErrorCode::NetworkUnavailable: return "NetworkUnavailable";
    case ErrorCode::DeadlineExceeded: return "DeadlineExceeded";
    case ErrorCode::FloodWait: return "FloodWait";
    case ErrorCode::NoSession: return "NoSession";
    case ErrorCode::SessionRevoked: return "SessionRevoked";
    case ErrorCode::AccountMismatch: return "AccountMismatch";
    case ErrorCode::StorageUnavailable: return "StorageUnavailable";
    case ErrorCode::StorageForeign: return "StorageForeign";
    case ErrorCode::StorageCorrupt: return "StorageCorrupt";
    case ErrorCode::StorageVersionUnsupported: return "StorageVersionUnsupported";
    case ErrorCode::EntropyUnavailable: return "EntropyUnavailable";
    case ErrorCode::ResourceLimit: return "ResourceLimit";
    case ErrorCode::PeerUnavailable: return "PeerUnavailable";
    case ErrorCode::AccessDenied: return "AccessDenied";
    case ErrorCode::SchemaUnsupported: return "SchemaUnsupported";
    case ErrorCode::ProtocolViolation: return "ProtocolViolation";
    case ErrorCode::PasswordInvalid: return "PasswordInvalid";
    case ErrorCode::Cancelled: return "Cancelled";
    case ErrorCode::Internal: return "Internal";
  }
  return "?";
}

const char* eventName(EventType t) {
  switch (t) {
    case EventType::None: return "None";
    case EventType::QrChanged: return "QrChanged";
    case EventType::PasswordNeeded: return "PasswordNeeded";
    case EventType::PasswordChecking: return "PasswordChecking";
    case EventType::AccountConfirmationRequired: return "AccountConfirmationRequired";
    case EventType::SavePending: return "SavePending";
    case EventType::Ready: return "Ready";
    case EventType::Cancelled: return "Cancelled";
    case EventType::PageReady: return "PageReady";
    case EventType::PageInvalidated: return "PageInvalidated";
    case EventType::Suspended: return "Suspended";
    case EventType::LoggedOut: return "LoggedOut";
    case EventType::Forgotten: return "Forgotten";
    case EventType::OperationFailed: return "OperationFailed";
  }
  return "?";
}

}  // namespace tgr
