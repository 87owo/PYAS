
#include "DriverCommon.h"

static LARGE_INTEGER Cookie;
constexpr ULONG MAX_REGISTRY_PATH_BYTES = MAXUSHORT - (MAXUSHORT % sizeof(WCHAR));

static BOOLEAN IsWriteAccess(ACCESS_MASK Access) {
    return (Access & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK |
        DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0;
}

static BOOLEAN IsValidRegistryName(PCUNICODE_STRING Name) {
    return Name && Name->Length <= Name->MaximumLength &&
        Name->Length % sizeof(WCHAR) == 0 && (Name->Buffer || Name->Length == 0);
}

static NTSTATUS CheckRegistryRule(PCUNICODE_STRING Path, ULONG Operation) {
    HANDLE Pid = PsGetCurrentProcessId();
    ULONG RuleCode = 0;
    BOOLEAN Kill = FALSE;

    if (!EvaluateRegistryRule(Pid, Path, Operation, &RuleCode, &Kill)) {
        return STATUS_SUCCESS;
    }

    SendMessageToUser(RuleCode, (ULONG)(ULONG_PTR)Pid, Path->Buffer, Path->Length);
    QueueRuleProcessTermination(Pid, Kill);
    return STATUS_ACCESS_DENIED;
}

static NTSTATUS CheckJoinedRegistryPath(PCUNICODE_STRING Base, PCUNICODE_STRING Suffix, ULONG Operation) {
    if (!IsValidRegistryName(Base) || !IsValidRegistryName(Suffix)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Suffix->Length == 0) return CheckRegistryRule(Base, Operation);
    if (Base->Length == 0) return CheckRegistryRule(Suffix, Operation);

    BOOLEAN NeedSeparator = Base->Buffer[Base->Length / sizeof(WCHAR) - 1] != L'\\';
    ULONG TotalBytes = (ULONG)Base->Length + Suffix->Length + (NeedSeparator ? sizeof(WCHAR) : 0);
    if (TotalBytes > MAX_REGISTRY_PATH_BYTES) return STATUS_NAME_TOO_LONG;

    PWCHAR Buffer = (PWCHAR)PyasAllocate(TotalBytes);
    if (!Buffer) return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(Buffer, Base->Buffer, Base->Length);
    PWCHAR Tail = Buffer + Base->Length / sizeof(WCHAR);
    if (NeedSeparator) *Tail++ = L'\\';
    RtlCopyMemory(Tail, Suffix->Buffer, Suffix->Length);

    UNICODE_STRING Path = { (USHORT)TotalBytes, (USHORT)TotalBytes, Buffer };
    NTSTATUS Status = CheckRegistryRule(&Path, Operation);
    PyasFree(Buffer);
    return Status;
}

static NTSTATUS CheckRegistryOpen(PVOID RootObject, PCUNICODE_STRING Name, ULONG Operation) {
    if (!IsValidRegistryName(Name)) return STATUS_INVALID_PARAMETER;
    if (!RootObject || (Name->Length && Name->Buffer[0] == L'\\')) {
        return CheckRegistryRule(Name, Operation);
    }

    PCUNICODE_STRING RootName = NULL;
    NTSTATUS Status = CmCallbackGetKeyObjectIDEx(&Cookie, RootObject, NULL, &RootName, 0);
    if (!NT_SUCCESS(Status)) return Status;
    if (!RootName) return STATUS_OBJECT_NAME_NOT_FOUND;

    Status = CheckJoinedRegistryPath(RootName, Name, Operation);
    CmCallbackReleaseKeyObjectIDEx(RootName);
    return Status;
}

static NTSTATUS CheckRegistryObject(PVOID Object, PCUNICODE_STRING ValueName, ULONG Operation) {
    PCUNICODE_STRING KeyName = NULL;
    NTSTATUS Status = CmCallbackGetKeyObjectIDEx(&Cookie, Object, NULL, &KeyName, 0);
    if (!NT_SUCCESS(Status)) return Status;
    if (!KeyName) return STATUS_OBJECT_NAME_NOT_FOUND;

    Status = ValueName ? CheckJoinedRegistryPath(KeyName, ValueName, Operation) :
        CheckRegistryRule(KeyName, Operation);
    CmCallbackReleaseKeyObjectIDEx(KeyName);
    return Status;
}

static NTSTATUS CheckRegistryRename(PREG_RENAME_KEY_INFORMATION Info) {
    PCUNICODE_STRING KeyName = NULL;
    NTSTATUS Status = CmCallbackGetKeyObjectIDEx(&Cookie, Info->Object, NULL, &KeyName, 0);
    if (!NT_SUCCESS(Status)) return Status;
    if (!IsValidRegistryName(KeyName)) {
        if (KeyName) CmCallbackReleaseKeyObjectIDEx(KeyName);
        return STATUS_OBJECT_NAME_INVALID;
    }

    Status = CheckRegistryRule(KeyName, OP_RENAME | OP_DELETE | OP_WRITE);
    if (NT_SUCCESS(Status)) {
        USHORT ParentLength = KeyName->Length;
        while (ParentLength && KeyName->Buffer[ParentLength / sizeof(WCHAR) - 1] != L'\\') {
            ParentLength -= sizeof(WCHAR);
        }

        UNICODE_STRING Parent = { ParentLength, ParentLength, KeyName->Buffer };
        Status = CheckJoinedRegistryPath(&Parent, Info->NewName, OP_RENAME | OP_CREATE | OP_WRITE);
    }

    CmCallbackReleaseKeyObjectIDEx(KeyName);
    return Status;
}

static NTSTATUS RegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2) {
    UNREFERENCED_PARAMETER(CallbackContext);

    if (!Argument2 || KeGetCurrentIrql() > APC_LEVEL) return STATUS_SUCCESS;

    REG_NOTIFY_CLASS Class = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    switch (Class) {
    case RegNtPreCreateKey:
        return CheckRegistryOpen(NULL, ((PREG_PRE_CREATE_KEY_INFORMATION)Argument2)->CompleteName,
            OP_CREATE | OP_WRITE);
    case RegNtPreCreateKeyEx: {
        auto Info = (PREG_CREATE_KEY_INFORMATION)Argument2;
        return CheckRegistryOpen(Info->RootObject, Info->CompleteName, OP_CREATE | OP_WRITE);
    }
    case RegNtPreOpenKey:
        return STATUS_SUCCESS;
    case RegNtPreOpenKeyEx: {
        auto Info = (PREG_OPEN_KEY_INFORMATION)Argument2;
        if (!IsWriteAccess(Info->DesiredAccess)) return STATUS_SUCCESS;
        return CheckRegistryOpen(Info->RootObject, Info->CompleteName, OP_CREATE | OP_WRITE);
    }
    case RegNtPreDeleteKey:
        return CheckRegistryObject(((PREG_DELETE_KEY_INFORMATION)Argument2)->Object, NULL, OP_DELETE);
    case RegNtPreSetValueKey: {
        auto Info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        return CheckRegistryObject(Info->Object, Info->ValueName, OP_WRITE);
    }
    case RegNtPreDeleteValueKey: {
        auto Info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        return CheckRegistryObject(Info->Object, Info->ValueName, OP_DELETE);
    }
    case RegNtPreRenameKey:
        return CheckRegistryRename((PREG_RENAME_KEY_INFORMATION)Argument2);
    case RegNtPreRestoreKey:
        return CheckRegistryObject(((PREG_RESTORE_KEY_INFORMATION)Argument2)->Object, NULL,
            OP_CREATE | OP_WRITE | OP_DELETE);
    case RegNtPreSetKeySecurity:
        return CheckRegistryObject(((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object, NULL, OP_WRITE);
    default:
        return STATUS_SUCCESS;
    }
}

NTSTATUS InitializeRegistryProtection(PDRIVER_OBJECT DriverObject) {
    if (Cookie.QuadPart != 0) return STATUS_SUCCESS;

    UNICODE_STRING Altitude;
    RtlInitUnicodeString(&Altitude, L"320000.4201");
    return CmRegisterCallbackEx(RegistryCallback, &Altitude, DriverObject, NULL, &Cookie, NULL);
}

NTSTATUS UninitializeRegistryProtection() {
    if (Cookie.QuadPart == 0) return STATUS_SUCCESS;
    NTSTATUS Status = CmUnRegisterCallback(Cookie);
    if (NT_SUCCESS(Status) || Status == STATUS_INVALID_PARAMETER) {
        Cookie.QuadPart = 0;
        return STATUS_SUCCESS;
    }

    return Status;
}

