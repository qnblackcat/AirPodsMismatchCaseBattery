// Private CoreBluetooth daemon classes in bluetoothd (iOS 17.1.1).

#import <Foundation/Foundation.h>

@interface CBDevice : NSObject
@property (nonatomic, readonly, copy) NSString *identifier;
@property (nonatomic) unsigned int accessoryStatusFlags;
@property (nonatomic) unsigned long long discoveryFlags;
@property (nonatomic) unsigned int objectDiscoveryProductID;
@end

@interface CBAccessoryInfo : NSObject
- (void)powerSourceRemove;
@end

@interface CBAccessoryDaemon : NSObject
@end
