#import <Cocoa/Cocoa.h>
#include "_cgo_export.h"

@interface SatorReopen : NSObject
@end

@implementation SatorReopen
- (void)reopen:(NSAppleEventDescriptor *)event withReply:(NSAppleEventDescriptor *)reply {
	satorReopen();
}
@end

// Installed after the app has finished launching, so it replaces AppKit's own
// handler instead of being replaced by it.
void sator_listen_reopen(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		static SatorReopen *handler;
		handler = [SatorReopen new];
		[[NSAppleEventManager sharedAppleEventManager] setEventHandler:handler
			andSelector:@selector(reopen:withReply:)
			forEventClass:kCoreEventClass
			andEventID:kAEReopenApplication];
	});
}
