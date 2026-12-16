// FSEvents stream for the watch folder (issue #60). See
// watch_fsevents_darwin.go for the contract.

#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>
#include <stdint.h>
#include <stdlib.h>

#include "_cgo_export.h"

struct wg_fsevents {
	FSEventStreamRef stream;
	dispatch_queue_t queue;
};

static void wg_fsevents_callback(ConstFSEventStreamRef stream, void *info,
		size_t count, void *paths, const FSEventStreamEventFlags flags[],
		const FSEventStreamEventId ids[]) {
	(void)stream;
	(void)ids;
	char **list = (char **)paths;
	for (size_t i = 0; i < count; i++) {
		wgFSEventsCallback((uintptr_t)info, list[i], (uint32_t)flags[i]);
	}
}

// wg_fsevents_start watches path from now on. Callbacks run on a private
// serial queue. Returns NULL on failure.
struct wg_fsevents *wg_fsevents_start(const char *path, uintptr_t handle,
		double latency, uint32_t flags) {
	CFStringRef cfpath = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
	if (cfpath == NULL) return NULL;
	CFArrayRef paths = CFArrayCreate(NULL, (const void **)&cfpath, 1, &kCFTypeArrayCallBacks);
	CFRelease(cfpath);
	if (paths == NULL) return NULL;

	FSEventStreamContext context = {0, (void *)handle, NULL, NULL, NULL};
	FSEventStreamRef stream = FSEventStreamCreate(NULL, wg_fsevents_callback,
		&context, paths, kFSEventStreamEventIdSinceNow, latency, flags);
	CFRelease(paths);
	if (stream == NULL) return NULL;

	dispatch_queue_t queue = dispatch_queue_create(
		"io.github.korjwl1.wireguide.watch-folder", DISPATCH_QUEUE_SERIAL);
	if (queue == NULL) {
		FSEventStreamRelease(stream);
		return NULL;
	}
	FSEventStreamSetDispatchQueue(stream, queue);
	if (!FSEventStreamStart(stream)) {
		FSEventStreamInvalidate(stream);
		FSEventStreamRelease(stream);
		dispatch_release(queue);
		return NULL;
	}
	struct wg_fsevents *w = malloc(sizeof *w);
	if (w == NULL) {
		FSEventStreamStop(stream);
		FSEventStreamInvalidate(stream);
		FSEventStreamRelease(stream);
		dispatch_release(queue);
		return NULL;
	}
	w->stream = stream;
	w->queue = queue;
	return w;
}

static void wg_fsevents_drain(void *context) { (void)context; }

// wg_fsevents_stop stops, invalidates and releases the stream. When it
// returns no callback is running and none will run again: invalidation
// unschedules the stream, and the empty synchronous job on the serial queue
// waits for a callback that was already running or queued.
void wg_fsevents_stop(struct wg_fsevents *w) {
	FSEventStreamStop(w->stream);
	FSEventStreamInvalidate(w->stream);
	dispatch_sync_f(w->queue, NULL, wg_fsevents_drain);
	FSEventStreamRelease(w->stream);
	dispatch_release(w->queue);
	free(w);
}
