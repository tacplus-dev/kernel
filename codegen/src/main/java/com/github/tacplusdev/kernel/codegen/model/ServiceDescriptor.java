package com.github.tacplusdev.kernel.codegen.model;

import java.util.ArrayList;
import java.util.List;

public class ServiceDescriptor {
    private String name;
    private String backendRpcName; // from service_backend_rpc annotation on service
    private boolean disableAuth;   // from auth_disabled in service_grpc/service_c2s/service_s2s annotation
    private boolean hasAuthAnnotation; // true if service has service_grpc, service_c2s, or service_s2s
    private List<String> authServices = List.of(); // from auth_services in service_s2s annotation
    private final List<RpcDescriptor> rpcs = new ArrayList<>();

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getBackendRpcName() { return backendRpcName; }
    public void setBackendRpcName(String backendRpcName) { this.backendRpcName = backendRpcName; }
    public boolean isDisableAuth() { return disableAuth; }
    public void setDisableAuth(boolean disableAuth) { this.disableAuth = disableAuth; }
    public boolean hasAuthAnnotation() { return hasAuthAnnotation; }
    public void setHasAuthAnnotation(boolean hasAuthAnnotation) { this.hasAuthAnnotation = hasAuthAnnotation; }
    public List<String> getAuthServices() { return authServices; }
    public void setAuthServices(List<String> authServices) { this.authServices = List.copyOf(authServices); }
    public List<RpcDescriptor> getRpcs() { return rpcs; }
}
