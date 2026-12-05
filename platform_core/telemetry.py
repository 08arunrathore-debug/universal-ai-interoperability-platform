"""Opt-in OpenTelemetry spans containing fixed operation metadata only."""
import asyncio
from contextlib import contextmanager
from functools import wraps
import inspect
import re

_provider=None
_OPERATIONS=frozenset({'http.request','task.run','model.complete','action.run','connector.request','vault.read','oauth.introspect','oauth.exchange','workflow.dispatch','workflow.execute'})


def valid_traceparent(value):
    """Restricted W3C version-00 profile; never accepts baggage or tracestate."""
    return (isinstance(value,str) and re.fullmatch(r'00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}',value) is not None
            and value[3:35]!='0'*32 and value[36:52]!='0'*16)


def trace_parent(value):
    if not valid_traceparent(value): return None
    from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
    return TraceContextTextMapPropagator().extract({'traceparent':value})


def configure(exporter,*,batch=True):
    """Trusted startup only. No environment-based resources or exporter discovery."""
    global _provider
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor,SimpleSpanProcessor,SpanExporter
    if _provider is not None: raise RuntimeError('tracing already configured')
    if not isinstance(exporter,SpanExporter) or type(batch) is not bool: raise TypeError('explicit span exporter required')
    provider=TracerProvider(resource=Resource({'service.name':'uaip','service.namespace':'universal-ai-platform'}))
    processor=BatchSpanProcessor(exporter,max_queue_size=2048,max_export_batch_size=256) if batch else SimpleSpanProcessor(exporter)
    provider.add_span_processor(processor); _provider=provider
    return provider


def shutdown():
    global _provider
    previous=_provider; _provider=None
    if previous is not None: previous.shutdown()


@contextmanager
def span(operation,*,parent=None):
    if operation not in _OPERATIONS: raise ValueError('fixed telemetry operation required')
    if _provider is None:
        yield None; return
    from opentelemetry.trace import SpanKind,Status,StatusCode
    tracer=_provider.get_tracer('platform_core')
    kind=SpanKind.SERVER if operation=='http.request' else SpanKind.CLIENT if operation in ('connector.request','vault.read','oauth.introspect','oauth.exchange') else SpanKind.INTERNAL
    with tracer.start_as_current_span(operation,context=parent,kind=kind,record_exception=False,set_status_on_exception=False) as current:
        try:
            yield current
        except BaseException as error:
            current.set_attribute('uaip.outcome','cancelled' if isinstance(error,asyncio.CancelledError) else 'failed')
            current.set_status(Status(StatusCode.ERROR))
            raise
        else:
            current.set_attribute('uaip.outcome','returned')


def observed(operation):
    def decorate(function):
        if inspect.iscoroutinefunction(function):
            @wraps(function)
            async def run(*args,**kwargs):
                with span(operation): return await function(*args,**kwargs)
        else:
            @wraps(function)
            def run(*args,**kwargs):
                with span(operation): return function(*args,**kwargs)
        return run
    return decorate


def trace_headers():
    if _provider is None: return {}
    from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
    carrier={}; TraceContextTextMapPropagator().inject(carrier)
    return {'traceparent':carrier['traceparent']} if 'traceparent' in carrier else {}


class TelemetryMiddleware:
    def __init__(self,app): self.app=app

    async def __call__(self,scope,receive,send):
        if scope['type']!='http' or _provider is None:
            return await self.app(scope,receive,send)
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
        parents=[value for name,value in scope.get('headers',[]) if name.lower()==b'traceparent']
        carrier={}
        if len(parents)==1 and len(parents[0])<=55:
            try: carrier={'traceparent':parents[0].decode('ascii')}
            except UnicodeError: pass
        parent=TraceContextTextMapPropagator().extract(carrier)
        with span('http.request',parent=parent) as current:
            method=scope.get('method')
            current.set_attribute('http.request.method',method if method in ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS') else 'OTHER')
            async def response(message):
                if message['type']=='http.response.start': current.set_attribute('http.response.status_code',message['status'])
                await send(message)
            await self.app(scope,receive,response)
