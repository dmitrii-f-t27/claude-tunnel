//go:build darwin && cgo

package ui

/*
#cgo darwin CFLAGS: -x objective-c -fobjc-arc
#cgo darwin LDFLAGS: -framework Cocoa

#import <Cocoa/Cocoa.h>
#include <stdlib.h>

static void uiStyleFooterItemSmall(const char *title) {
	if (title == NULL || title[0] == '\0') {
		return;
	}
	NSString *expected = [NSString stringWithUTF8String:title];
	if (expected == nil) {
		return;
	}
	void (^apply)(void) = ^{
		@autoreleasepool {
			if (NSApp == nil) {
				return;
			}
			id delegate = [NSApp delegate];
			if (delegate == nil) {
				return;
			}
			NSMenu *rootMenu = nil;
			@try {
				id obj = [delegate valueForKey:@"menu"];
				if ([obj isKindOfClass:[NSMenu class]]) {
					rootMenu = (NSMenu *)obj;
				}
			} @catch (NSException *ex) {
				(void)ex;
				return;
			}
			if (rootMenu == nil) {
				return;
			}
			for (NSMenuItem *item in [[rootMenu itemArray] reverseObjectEnumerator]) {
				if ([[item title] isEqualToString:expected]) {
					NSFont *smallFont = [NSFont systemFontOfSize:[NSFont smallSystemFontSize]];
					NSDictionary *attrs = @{ NSFontAttributeName: smallFont };
					[item setAttributedTitle:[[NSAttributedString alloc] initWithString:expected attributes:attrs]];
					break;
				}
			}
		}
	};
	if ([NSThread isMainThread]) {
		apply();
	} else {
		dispatch_async(dispatch_get_main_queue(), apply);
	}
}
*/
import "C"

import "unsafe"

func styleFooterItemSmall(title string) {
	if title == "" {
		return
	}
	cs := C.CString(title)
	defer C.free(unsafe.Pointer(cs))
	C.uiStyleFooterItemSmall(cs)
}
