// SPDX-License-Identifier: Apache-2.0
package com.jadaptive.mcp;

import java.util.*;
import java.nio.charset.StandardCharsets;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** A data-only form. No command authority, credential routing or process handles. */
final class AiForm {
    private static final ObjectMapper JSON=new ObjectMapper();
    private static final Set<String> INPUTS=Set.of("text","textarea","number","email","date","select","radio","checkbox");
    private static final Set<String> STATIC=Set.of("note","warning","command","summary");
    final String title;
    final Map<String,Object> wizard;
    private final JsonNode pages;
    private final Set<String> local=new HashSet<>();

    @SuppressWarnings("unchecked")
    AiForm(Map<String,Object> args) {
        require(args.keySet().equals(Set.of("title","wizard")));
        require(args.get("title") instanceof String);
        title=(String)args.get("title");
        require(!title.isBlank() && title.length()<=100 && title.codePoints().noneMatch(Character::isISOControl));
        byte[] bytes=JSON.writeValueAsBytes(args.get("wizard"));
        require(bytes.length<=5000);
        JsonNode schema=JSON.readTree(bytes);
        require(schema.size()==2 && "secure-relay/form/1".equals(schema.path("schema").asString("")));
        pages=schema.path("pages");
        require(pages.isArray() && pages.size()>0 && pages.size()<=12);
        Set<String> pageIds=new HashSet<>(),ids=new HashSet<>(),refs=new HashSet<>();
        int count=0;
        boolean submit=false;
        for(var p:pages){
            String page=id(p);
            require(pageIds.add(page) && p.path("fields").isArray() && p.path("actions").isArray()
                    && p.path("actions").size()>0 && p.path("actions").size()<=10);
            label(p,"title",100);
            condition(p,"visibleWhen",refs);
            for(var f:p.path("fields")){
                require(++count<=48);
                condition(f,"visibleWhen",refs);
                String type=f.path("type").asString("");
                if(STATIC.contains(type)){ require(!f.has("id")); continue; }
                require(INPUTS.contains(type) && ids.add(id(f)));
                label(f,"label",256);
                condition(f,"enabledWhen",refs);
                condition(f,"requiredWhen",refs);
                if(f.has("submit")){
                    require(f.get("submit").isBoolean());
                    if(!f.get("submit").asBoolean()) local.add(id(f));
                }
                if(type.equals("select")||type.equals("radio")){
                    var options=f.path("options");
                    require(options.isArray() && options.size()>0 && options.size()<=32);
                    Set<String> choices=new HashSet<>();
                    for(var o:options){
                        label(o,"label",256);
                        label(o,"value",100);
                        require(choices.add(o.get("value").asString()));
                    }
                }
                refs.add(id(f));
            }
            Set<String> actions=new HashSet<>();
            for(var a:p.path("actions")){
                require(actions.add(id(a)));
                label(a,"label",100);
                condition(a,"visibleWhen",refs);
                condition(a,"enabledWhen",refs);
                String type=a.path("type").asString("");
                require(Set.of("next","submit","back","reset","cancel").contains(type));
                submit|=type.equals("submit");
            }
            refs.add("$"+page);
        }
        require(submit);
        wizard=JSON.readValue(bytes,Map.class);
    }

    private static void require(boolean value){
        if(!value) throw new IllegalArgumentException("Invalid relay form");
    }
    private static void label(JsonNode item,String key,int limit){
        var v=item.path(key);
        require(v.isString() && !v.asString().isBlank() && v.asString().length()<=limit);
    }
    private static String id(JsonNode item){
        var v=item.path("id");
        require(v.isString() && v.asString().matches("[a-z][a-z0-9_-]{0,31}"));
        return v.asString();
    }
    private static void condition(JsonNode item,String name,Set<String> refs){
        if(!item.has(name))return;
        var c=item.get(name);
        require(c.size()==2 && refs.contains(c.path("field").asString(""))
                && c.path("equals").isString() && c.get("equals").asString().length()<=512);
    }

    // Local-only switches and Next identifiers intentionally never leave the renderer.
    // Validate observable conditions; unknown route data cannot confer authority.
    private boolean possible(JsonNode item,String key,Map<String,String> data){
        if(!item.has(key))return true;
        var c=item.get(key);
        String ref=c.get("field").asString();
        return ref.startsWith("$") || local.contains(ref) || c.get("equals").asString().equals(data.get(ref));
    }
    private boolean certain(JsonNode item,String key,Map<String,String> data){
        if(!item.has(key))return true;
        var c=item.get(key);
        return c.get("equals").asString().equals(data.get(c.get("field").asString()));
    }

    Map<String,Object> result(String raw){
        require(raw.getBytes(StandardCharsets.UTF_8).length<=6000);
        var reply=JSON.readTree(raw);
        require(reply.size()==2 && reply.path("action").isString() && reply.path("values").isObject());
        String action=reply.get("action").asString();
        Map<String,String> data=new LinkedHashMap<>();
        for(var entry:reply.get("values").properties()){
            var value=entry.getValue();
            require(value.isString() && value.asString().length()<=512 && !local.contains(entry.getKey()));
            data.put(entry.getKey(),value.asString());
        }
        var unseen=new HashSet<>(data.keySet());
        for(var p:pages){
            if(!possible(p,"visibleWhen",data)) continue;
            boolean mandatory=certain(p,"visibleWhen",data);
            for(var f:p.get("fields")){
                if(!f.has("id") || local.contains(id(f))) continue;
                if(!data.containsKey(id(f))){
                    require(!mandatory || !certain(f,"visibleWhen",data) || !certain(f,"enabledWhen",data));
                    continue;
                }
                require(possible(f,"visibleWhen",data) && possible(f,"enabledWhen",data));
                unseen.remove(id(f));
                validate(f,data.get(id(f)),data);
            }
            boolean next=false;
            for(var a:p.get("actions")){
                if(!possible(a,"visibleWhen",data)||!possible(a,"enabledWhen",data))continue;
                String type=a.get("type").asString();
                if(type.equals("submit") && action.equals(id(a)) && unseen.isEmpty())
                    return Map.of("action",action,"values",Map.copyOf(data));
                next|=type.equals("next");
            }
            if(mandatory && !next)break;
        }
        throw new IllegalArgumentException("Unexpected form result");
    }

    private void validate(JsonNode f,String s,Map<String,String> data){
        var v=f.path("validation");
        String type=f.get("type").asString();
        boolean required=v.path("required").asBoolean(false) ||
                (f.has("requiredWhen") && certain(f,"requiredWhen",data));
        if(type.equals("checkbox"))require(s.equals("true") || (!required && s.equals("false")));
        if(required)require(!s.isBlank());
        if(s.isEmpty())return;
        require(s.length()>=v.path("minLength").asInt(0) && s.length()<=v.path("maxLength").asInt(512));
        if(type.equals("radio")||type.equals("select"))
            require(f.get("options").valueStream().anyMatch(o->s.equals(o.get("value").asString())));
        if(v.has("allowed"))require(v.get("allowed").valueStream().anyMatch(x->s.equals(x.asString())));
        if(v.has("matchesField") && !local.contains(v.get("matchesField").asString()))
            require(s.equals(data.get(v.get("matchesField").asString())));
        if(type.equals("number")){
            double number=Double.parseDouble(s);
            require(number>=v.path("min").asDouble(-Double.MAX_VALUE) && number<=v.path("max").asDouble(Double.MAX_VALUE));
        }
        for(String fmt:List.of(type,v.path("format").asString(""))){
            switch(fmt){
                case "number" -> require(s.matches("-?[0-9]{1,15}([.][0-9]{1,15})?"));
                case "email" -> require(s.matches("[^\\s@]+@[^\\s@]+[.][^\\s@]+"));
                case "date" -> require(s.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}") && java.time.LocalDate.parse(s).toString().equals(s));
                case "hostname" -> {
                    require(s.length()<=253);
                    for(String part:s.split("[.]",-1)) require(part.matches("(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"));
                }
                case "ipv4" -> {
                    String[] parts=s.split("[.]",-1);
                    require(parts.length==4);
                    for(String part:parts)require(part.matches("0|[1-9][0-9]{0,2}") && Integer.parseInt(part)<=255);
                }
            }
        }
    }
}
