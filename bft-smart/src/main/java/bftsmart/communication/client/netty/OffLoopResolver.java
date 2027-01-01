package bftsmart.communication.client.netty;

import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.resolver.InetNameResolver;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Promise;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;

/**
 * FIT-LDAP: looks names up in a thread of their own. By default Netty does it in the event loop, which also
 * carries the traffic of the replicas that are alive: the name of a replica that is down may take many seconds
 * to fail, and nothing would get through meanwhile.
 */
final class OffLoopResolver extends AddressResolverGroup<InetSocketAddress> {

	static final OffLoopResolver INSTANCE = new OffLoopResolver();

	@Override
	protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
		return new InetNameResolver(executor) {
			@Override
			protected void doResolve(String name, Promise<InetAddress> promise) {
				lookUp(name, () -> promise.trySuccess(InetAddress.getByName(name)), promise);
			}

			@Override
			protected void doResolveAll(String name, Promise<List<InetAddress>> promise) {
				lookUp(name, () -> promise.trySuccess(List.of(InetAddress.getAllByName(name))), promise);
			}
		}.asAddressResolver();
	}

	private interface Lookup {
		void run() throws UnknownHostException;
	}

	private static void lookUp(String name, Lookup lookup, Promise<?> promise) {
		Thread thread = new Thread(() -> {
			try {
				lookup.run();
			} catch (UnknownHostException | RuntimeException e) {
				promise.tryFailure(e);
			}
		}, "Lookup of " + name);
		thread.setDaemon(true);
		thread.start();
	}
}
