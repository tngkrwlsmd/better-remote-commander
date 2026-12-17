/* WDK component. No DriverEntry or public IOCTL. Trusted lifecycle caller
 * must register the launcher before spawning any work and drain all workers
 * before shutdown. All process-table entries own a referenced EPROCESS. */
#ifndef BRC_KERNEL_SCOPE_H
#define BRC_KERNEL_SCOPE_H
#include <fltKernel.h>
typedef enum _BRC_REQUEST_SCOPE {
 BrcRequestUnknown=0,BrcRequestOrdinary=1,BrcRequestWorker=2
} BRC_REQUEST_SCOPE;
NTSTATUS BrcStartScopeTracking(void);
NTSTATUS BrcEnrollTrustedLauncher(PEPROCESS Launcher);
NTSTATUS BrcStopScopeTracking(void);
BRC_REQUEST_SCOPE BrcGetRequestScope(PFLT_CALLBACK_DATA Data);
/* Only opened objects, at PASSIVE_LEVEL with kernel APCs enabled.
 * Caller must handle unavailable evidence; never authorize a destructive
 * pre-create using a later, post-create identity query. */
NTSTATUS BrcQueryOpenedFileId(PCFLT_RELATED_OBJECTS Objects,FILE_ID_INFORMATION *Identity);
#endif
