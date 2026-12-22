#import <Foundation/Foundation.h>
#import <Bridge/Bridge.h>

NS_ASSUME_NONNULL_BEGIN

// Normalize the C and Objective-C error conventions of generated bindings.
// Native views never receive Go errors containing remote data.
static inline NSString * _Nullable RBPreview(NSString *link) {
    NSError *error = nil;
    NSString *s = BridgePreviewLink(link, &error);
    return error == nil ? s : nil;
}
static inline BridgeSession * _Nullable RBSession(NSString *link) {
    NSError *error = nil;
    BridgeSession *s = BridgeNewSession(link, nil, &error);
    return error == nil ? s : nil;
}
static inline BOOL RBDial(BridgeSession *s, BOOL changed) {
    NSError *error = nil;
    BOOL ok = changed ? [s networkChanged:&error] : [s connect:&error];
    return ok && error == nil;
}
static inline NSString * _Nullable RBStatus(BridgeRules *r) {
    NSError *error = nil;
    NSString *v = [r snapshot:&error];
    return error == nil ? v : nil;
}
static inline NSString * _Nullable RBInspect(BridgeRules *r, NSString *text, NSString *url, int64_t hours) {
    NSError *error = nil;
    NSString *v = [r preview:text source:url hours:hours error:&error];
    return error == nil ? v : nil;
}
static inline NSString * _Nullable RBQuery(BridgeRules *r, NSString *host) {
    NSError *error = nil;
    NSString *v = [r query:host error:&error];
    return error == nil ? v : nil;
}
static inline BOOL RBSave(BridgeRules *r, NSString *token) {
    NSError *e = nil;
    return [r apply:token error:&e] && e == nil;
}
static inline BOOL RBRefresh(BridgeRules *r, BOOL force) {
    NSError *e = nil;
    return [r refresh:force error:&e] && e == nil;
}
static inline BOOL RBSelect(BridgeRules *r, BOOL on) {
    NSError *e = nil;
    return [r selectRules:on error:&e] && e == nil;
}
static inline BOOL RBInterval(BridgeRules *r, int64_t hours, NSString *revision) {
    NSError *e = nil;
    return [r changeInterval:hours revision:revision error:&e] && e == nil;
}
static inline BOOL RBForget(BridgeRules *r) {
    NSError *e = nil;
    return [r forget:&e] && e == nil;
}

NS_ASSUME_NONNULL_END
