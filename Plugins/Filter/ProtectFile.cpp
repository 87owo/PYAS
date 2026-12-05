
#include "DriverCommon.h"

static BOOLEAN BlockFileOperation(
    PFLT_CALLBACK_DATA Data, PCUNICODE_STRING Path, ULONG Operation,
    PYAS_EVENT_REQUEST Request, ACCESS_MASK AccessMask
) {
    HANDLE Pid = ULongToHandle(FltGetRequestorProcessId(Data));
    ULONG RuleCode = 0;
    BOOLEAN Kill = FALSE;
    ULONG MatchedOperations = 0;
    if (!EvaluateFileRule(Pid, Path, Operation, NULL, 0, &RuleCode, &Kill, &MatchedOperations)) {
        return FALSE;
    }

    SendMessageToUser(RuleCode, (ULONG)(ULONG_PTR)Pid, Path->Buffer, Path->Length,
        MatchedOperations, Request, AccessMask);
    QueueRuleProcessTermination(Pid, Kill);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return TRUE;
}

static BOOLEAN CanCheckFileOperation(PFLT_CALLBACK_DATA Data) {
    return Data->RequestorMode == UserMode && KeGetCurrentIrql() <= APC_LEVEL;
}

static BOOLEAN CheckFileSource(
    PFLT_CALLBACK_DATA Data, ULONG Operation,
    PYAS_EVENT_REQUEST Request = PyasEventOperation, ACCESS_MASK AccessMask = 0
) {
    PFLT_FILE_NAME_INFORMATION NameInfo = NULL;
    NTSTATUS Status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &NameInfo);
    if (!NT_SUCCESS(Status) || !NameInfo) return FALSE;

    BOOLEAN Blocked = NT_SUCCESS(FltParseFileNameInformation(NameInfo)) &&
        NameInfo->Name.Buffer && NameInfo->Name.Length &&
        BlockFileOperation(Data, &NameInfo->Name, Operation, Request, AccessMask);
    FltReleaseFileNameInformation(NameInfo);
    return Blocked;
}

static BOOLEAN CheckFileDestination(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
    HANDLE RootDirectory, PWSTR FileName, ULONG FileNameLength, ULONG Operation,
    PYAS_EVENT_REQUEST Request
) {
    if (!FileNameLength || FileNameLength % sizeof(WCHAR)) return FALSE;

    PFLT_FILE_NAME_INFORMATION NameInfo = NULL;
    NTSTATUS Status = FltGetDestinationFileNameInformation(FltObjects->Instance,
        FltObjects->FileObject, RootDirectory, FileName, FileNameLength,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &NameInfo);
    if (!NT_SUCCESS(Status) || !NameInfo) return FALSE;

    BOOLEAN Blocked = NameInfo->Name.Buffer && NameInfo->Name.Length &&
        BlockFileOperation(Data, &NameInfo->Name, Operation, Request, 0);
    FltReleaseFileNameInformation(NameInfo);
    return Blocked;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG Options = Data->Iopb->Parameters.Create.Options;
    ULONG Disposition = (Options >> 24) & 0xFF;
    ACCESS_MASK DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

    ULONG Operation = 0;
    if (Disposition == FILE_CREATE || Disposition == FILE_SUPERSEDE ||
        Disposition == FILE_OVERWRITE || Disposition == FILE_OVERWRITE_IF ||
        Disposition == FILE_OPEN_IF) {
        Operation |= OP_CREATE;
    }
    if (Disposition == FILE_SUPERSEDE || Disposition == FILE_OVERWRITE ||
        Disposition == FILE_OVERWRITE_IF ||
        (DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
            FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL))) {
        Operation |= OP_WRITE;
    }
    if ((DesiredAccess & (DELETE | FILE_DELETE_CHILD)) || (Options & FILE_DELETE_ON_CLOSE)) {
        Operation |= OP_DELETE;
    }

    return Operation && CheckFileSource(Data, Operation, PyasEventFileCreateOrOpen, DesiredAccess) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreSetInfo(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    const auto& Parameters = Data->Iopb->Parameters.SetFileInformation;
    ULONG Operation = 0;
    BOOLEAN Rename = FALSE;
    BOOLEAN Link = FALSE;

    switch (Parameters.FileInformationClass) {
    case FileDispositionInformation:
        Operation = OP_DELETE;
        break;
    case FileDispositionInformationEx:
        if (Parameters.Length >= sizeof(FILE_DISPOSITION_INFORMATION_EX) && Parameters.InfoBuffer &&
            (((PFILE_DISPOSITION_INFORMATION_EX)Parameters.InfoBuffer)->Flags & FILE_DISPOSITION_DELETE)) {
            Operation = OP_DELETE;
        }
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
        Operation = OP_RENAME;
        Rename = TRUE;
        break;
    case FileLinkInformation:
    case FileLinkInformationEx:
        Link = TRUE;
        Operation = OP_CREATE;
        break;
    case FileEndOfFileInformation:
    case FileAllocationInformation:
    case FileValidDataLengthInformation:
        Operation = OP_WRITE;
        break;
    default:
        break;
    }

    PYAS_EVENT_REQUEST Request = Rename ? PyasEventFileRename :
        (Link ? PyasEventFileLink : PyasEventOperation);
    if (Operation && CheckFileSource(Data, Operation, Request)) return FLT_PREOP_COMPLETE;
    if (Rename && Parameters.InfoBuffer && Parameters.Length >= FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        auto Info = (PFILE_RENAME_INFORMATION)Parameters.InfoBuffer;
        if (Info->FileNameLength <= Parameters.Length - FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) &&
            CheckFileDestination(Data, FltObjects, Info->RootDirectory, Info->FileName,
                Info->FileNameLength, OP_RENAME | OP_CREATE | OP_WRITE, Request)) {
            return FLT_PREOP_COMPLETE;
        }
    }
    if (Link && Parameters.InfoBuffer && Parameters.Length >= FIELD_OFFSET(FILE_LINK_INFORMATION, FileName)) {
        auto Info = (PFILE_LINK_INFORMATION)Parameters.InfoBuffer;
        if (Info->FileNameLength <= Parameters.Length - FIELD_OFFSET(FILE_LINK_INFORMATION, FileName) &&
            CheckFileDestination(Data, FltObjects, Info->RootDirectory, Info->FileName,
                Info->FileNameLength, OP_CREATE | OP_WRITE, Request)) {
            return FLT_PREOP_COMPLETE;
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreWrite(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data) || !Data->Iopb->Parameters.Write.Length ||
        (Data->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return CheckFileSource(Data, OP_WRITE) ? FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_SetSecurity(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    return CanCheckFileOperation(Data) && CheckFileSource(Data, OP_WRITE) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_FileSystemControl(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data) || Data->Iopb->MinorFunction != IRP_MN_USER_FS_REQUEST) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    switch (Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode) {
    case FSCTL_SET_ZERO_DATA:
    case FSCTL_OFFLOAD_WRITE:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX:
    case FSCTL_SET_REPARSE_POINT:
    case FSCTL_DELETE_REPARSE_POINT:
        return CheckFileSource(Data, OP_WRITE, PyasEventFileSystemControl,
            Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode) ?
            FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
}

