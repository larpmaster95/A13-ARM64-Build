package dev.a13.glassprobe;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.Context;
import android.net.Uri;
import android.provider.Settings;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

public final class MainActivity extends Activity {
    static final String EXPECTED_IMG="596a6e35820adf6fa36d80c2939ea0ae09593e53a88b7038ca257fd29bf0cba0";
    static final String EXPECTED_ZIP="32dde24381be3344ae79b7a55085829f300b55a91a62f29a78b36e5267d18840";
    static final int BG=0xff101720, CARD=0xff202c39, FG=0xfff1f5f8, MUTED=0xffadc0d2, ACC=0xff8be5d2;
    static final int CHOOSE_DONOR=31, CHOOSE_LOG=32;
    LinearLayout root;
    TextView report, donor, hints, state;
    volatile boolean working;
    String snapshot="",scan="",imported="";
    int dp(int v){return (int)(getResources().getDisplayMetrics().density*v+.5f);}
    TextView text(String value,int size,int color,boolean bold) {
        TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setTextColor(color);
        if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        t.setPadding(0,dp(3),0,dp(5));return t;
    }
    LinearLayout panel(String title){
        LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(16),dp(13),dp(16),dp(13));
        GradientDrawable p=new GradientDrawable();p.setColor(CARD);p.setCornerRadius(dp(17));l.setBackground(p);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(12);root.addView(l,lp);
        l.addView(text(title,17,FG,true));return l;
    }
    void button(LinearLayout l,String label,Runnable action){
        Button b=new Button(this);b.setAllCaps(false);b.setText(label);b.setTextColor(FG);
        b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff34465b));
        l.addView(b,new LinearLayout.LayoutParams(-1,dp(50)));
        b.setOnClickListener(v->action.run());
    }
    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(BG);
        ScrollView scroll=new ScrollView(this);scroll.setBackgroundColor(BG);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(18),dp(18),dp(18),dp(30));
        scroll.addView(root);setContentView(scroll);
        root.addView(text("A13 Glass Lab",30,FG,true));
        root.addView(text("ColorOS 16 · R1 device compatibility probe",14,ACC,true));
        root.addView(text("Read-only experimental diagnostics. No root, partition writes, SELinux changes, or forced DSU installation.",13,MUTED,false));
        LinearLayout c=panel("Current boot");
        state=text("Collecting device state…",14,ACC,true);c.addView(state);
        report=text("",13,FG,false);report.setTextIsSelectable(true);c.addView(report);
        button(c,"Refresh device state",()->refresh());
        button(c,"Open Android developer options",()->{
            try{startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));}
            catch(Exception e){toast("Open developer options in Android Settings.");}
        });
        LinearLayout d=panel("Exact ColorOS donor");
        d.addView(text("Android 16 / API 36 · realme MT6835 port\nA13 audit: mixed ABI present, VNDK 31 present, signed ADB APEX present. Legacy BPF cohort and USB runtime remain unverified.",13,MUTED,false));
        donor=text("Select the original donor ZIP or raw system.img to verify SHA-256.",13,FG,false);d.addView(donor);
        button(d,"Verify donor file",()->pick(CHOOSE_DONOR));
        LinearLayout h=panel("Boot failure analysis");
        h.addView(text("Import the report from the authorized computer's collect-boot.sh. ADB at a stuck logo depends on the guest USB service and prior authorization.",13,MUTED,false));
        hints=text("No boot log imported.",14,FG,false);hints.setTextIsSelectable(true);h.addView(hints);
        button(h,"Import ADB boot report",()->pick(CHOOSE_LOG));
        button(h,"Copy diagnostics",()->{
            ((ClipboardManager)getSystemService(Context.CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("A13 boot diagnostics", snapshot+"\n"+scan+"\n"+imported));
            toast("Report copied. Review before sharing.");
        });
        LinearLayout gates=panel("Boot readiness");
        gates.addView(text("Zygote & SystemServer • device validation required\nSELinux • enforcing required\nBPF • stock Android 16 needs kernel 5.4+; see Current boot\nUSB • authorized ADB / MTP validation required\nNative ColorOS blur • test after SystemUI starts",14,FG,false));
        refresh();
    }
    void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
    String cmd(String... args){
        try {
            Process p=new ProcessBuilder(args).redirectErrorStream(true).start();
            if(!p.waitFor(3,TimeUnit.SECONDS)){p.destroy();return "unavailable (timeout)";}
            ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[512];
            try(InputStream in=p.getInputStream()){int n;while((n=in.read(b))!=-1&&out.size()<8192)out.write(b,0,n);}
            String s=new String(out.toByteArray(),StandardCharsets.UTF_8).trim();
            return s.isEmpty()?"unavailable":s;
        }catch(Exception e){return "unavailable";}
    }
    String prop(String key){return cmd("/system/bin/getprop",key);}
    void refresh(){
        new Thread(()->{
            String kernel=cmd("/system/bin/uname","-r"),se=cmd("/system/bin/getenforce");
            String fp=prop("ro.system.build.fingerprint"), boot=prop("sys.boot_completed"), zyg=prop("init.svc.zygote");
            StringBuilder s=new StringBuilder();
            s.append("Model: ").append(Build.MODEL).append("\nKernel: ").append(kernel).append("\nSELinux: ").append(se).append("\n");
            String[] keys={"ro.system.build.fingerprint","ro.vendor.build.fingerprint","ro.build.version.sdk","ro.vendor.build.version.sdk","ro.vndk.version","ro.product.cpu.abilist","ro.zygote","init.svc.zygote","init.svc.zygote_secondary","init.svc.apexd","init.svc.surfaceflinger","init.svc.adbd","init.svc.netbpfload","init.svc.bpfloader","sys.boot_completed","sys.usb.config","sys.usb.state","sys.usb.configfs","ro.surface_flinger.supports_background_blur"};
            for(String k:keys)s.append(k).append(" = ").append(prop(k)).append("\n");
            s.append("SystemServer: ").append("1".equals(boot)?"Android reports boot completed; framework operational.":"not confirmed by boot completion").append("\n");
            s.append(bpfGate(kernel)).append("\n");
            s.append("Scope: current running OS only. Properties may be unavailable to an ordinary app.\n");
            snapshot=s.toString();
            boolean match=Build.MODEL.equalsIgnoreCase("SM-A136B")&&kernel.startsWith("4.14");
            String phase=fp.contains("oplus/ossi")||fp.contains("RE5C94L1")?"ColorOS candidate detected":"Current host system";
            runOnUiThread(()->{state.setText((match?"A13 target detected":"Check target device")+" · "+phase);report.setText(snapshot);});
        }).start();
    }
    void pick(int request){
        if(working){toast("An input is being checked.");return;}
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.setType("*/*");i.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(i,request);
    }
    @Override protected void onActivityResult(int req,int result,Intent data){
        super.onActivityResult(req,result,data);
        if(result!=RESULT_OK||data==null||data.getData()==null||working)return;
        Uri u=data.getData();
        working=true;
        if(req==CHOOSE_DONOR){
            donor.setText("Hashing file. Large images may take several minutes…");
            new Thread(()->{
                try(InputStream in=getContentResolver().openInputStream(u)){
                    if(in==null)throw new IOException("Cannot open input");
                    MessageDigest md=MessageDigest.getInstance("SHA-256");
                    byte[] b=new byte[1024*1024];long total=0,last=0;int n;
                    while((n=in.read(b))!=-1){md.update(b,0,n);total+=n;
                        if(total-last>=256L*1024*1024){last=total;long bytes=total;runOnUiThread(()->donor.setText("Hashing… "+(bytes/(1024*1024))+" MiB"));}
                    }
                    StringBuilder hex=new StringBuilder();for(byte x:md.digest())hex.append(String.format(Locale.ROOT,"%02x",x&255));
                    String hash=hex.toString();
                    boolean match=EXPECTED_IMG.equals(hash)||EXPECTED_ZIP.equals(hash);
                    scan=(match?"Exact audited donor matched.":"Different donor: compatibility report does not apply.")+"\nBytes: "+total+"\nSHA-256: "+hash+"\nBoot readiness is still unverified.";
                }catch(Exception e){scan="Donor verification failed: "+e.getClass().getSimpleName();}
                finally{working=false;runOnUiThread(()->donor.setText(scan));}
            }).start();
        }else if(req==CHOOSE_LOG){
            new Thread(()->{
                try(InputStream in=getContentResolver().openInputStream(u)){
                    if(in==null)throw new IOException("Cannot open input");
                    ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[8192];
                    int n;while(out.size()<1024*1024&&(n=in.read(b,0,Math.min(b.length,1024*1024-out.size())))!=-1)out.write(b,0,n);
                    imported=analyze(new String(out.toByteArray(),StandardCharsets.UTF_8));
                }catch(Exception e){imported="Unable to read report: "+e.getClass().getSimpleName();}
                finally{working=false;runOnUiThread(()->hints.setText(imported));}
            }).start();
        }else working=false;
    }
    /** Stock Android 16 (25Q2+) network BPF loading needs kernel 5.4 or newer. */
    static String bpfGate(String kernel){
        java.util.regex.Matcher m=java.util.regex.Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})").matcher(kernel);
        if(!m.find())return "BPF kernel gate: unknown (kernel version unreadable)";
        int major=Integer.parseInt(m.group(1)),minor=Integer.parseInt(m.group(2));
        return major>5||(major==5&&minor>=4)
            ?"BPF kernel gate: version meets 5.4 (features still untested)"
            :"BPF kernel gate: BLOCKED for stock Android 16 (below 5.4; needs patched BPF components or a suitable kernel)";
    }
    static boolean near(String s,String name,String... failures){
        for(String line:s.split("\\r?\\n"))if(line.contains(name))for(String f:failures)if(line.contains(f))return true;
        return false;
    }
    static String analyze(String raw){
        String s=raw.toLowerCase(Locale.ROOT);StringBuilder b=new StringBuilder("Observed indications (verify against full log):\n");
        if(near(s,"zygote","abort","failed","fatal","exception","preload"))b.append("• Zygote startup/preload failure: check ABI and missing classes or native symbols.\n");
        if(near(s,"systemserver","exception","fatal","failed")||near(s,"system_server","fatal","crash","exception"))b.append("• SystemServer failure: capture the first exception and its cause.\n");
        if(near(s,"bpf","verifier","unsupported","requires kernel","failed","invalid"))b.append("• BPF error: compare kernel support and matching loader/tethering implementation.\n");
        if(s.contains("avc: denied"))b.append("• SELinux denial: compare affected domains and labels with the vendor policy. Keep enforcing.\n");
        if(near(s,"apex","signature","failed","verification","mount error"))b.append("• APEX issue: verify signing and activation compatibility.\n");
        if(near(s,"configfs","failed","error")||s.contains("gadget_dev_desc_udc_store"))b.append("• USB/configfs issue: inspect Samsung vendor gadget handling.\n");
        if(near(s,"surfaceflinger","fatal","failed","crash")||near(s,"composer","failed","unavailable"))b.append("• Graphics/composer problem: verify legacy HAL and rendering support.\n");
        if(s.contains("cannot link executable"))b.append("• Native linker failure: inspect the missing ELF dependency.\n");
        if(b.toString().endsWith(":\n"))b.append("No recognized failure signature in the imported portion.");
        return b.toString();
    }
}
